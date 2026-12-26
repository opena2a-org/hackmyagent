#!/usr/bin/env node
// npm run bench:benign
//
// Runs the scanner on every skill of manifest.json as a user would (the built
// CLI, default settings, sharing off, telemetry off), prints the tables and
// writes <scanner version>.json, the per-skill rows beside it in
// <scanner version>.skills.json, and <scanner version>.md under
// .cache/benign-skills/results/ at the repository root. That folder is ignored
// by git: a reading belongs to the person who ran the command and is not
// committed. One rule decides "flagged": at least one finding of severity high
// or critical, in any check. The tables are that figure, the counts by
// severity, the table by check, the SKILL-MEM-001 matches and the skills not
// scanned.
//
//   node benchmarks/benign-skills/run.mjs                    both readings
//   node benchmarks/benign-skills/run.mjs --only build       this checkout's dist/cli.js
//   node benchmarks/benign-skills/run.mjs --only released    the version on the npm registry
//   node benchmarks/benign-skills/run.mjs --released 0.33.2  that exact released version
//   --concurrency <n> (default 4)   --timeout-ms <n> per scan (default 120000)
//   --reuse-scans   write the tables again from the scans the last run kept in the cache
//
// The corpus is not in the repository. It is fetched again from the manifest
// into .cache/benign-skills/ at the repository root (ignored by git), and the
// sha256 of every file is computed and must give the one digest the manifest
// has for the skill. A skill with a changed, an added or a removed file is
// reported and not scanned. Fetched files are read and scanned as text:
// nothing fetched is executed or installed.

import fs from 'node:fs';
import path from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import {
  readManifest, verifyEntryFiles, tarGzFiles, findingsSummary, failedFindings, rateRow, severityRow, byCheckTable,
  memoryWriteMatch, groupMemoryMatches, FLAG_RULE, FLAGGED_NAME, NOT_DECIDED, SPLITS, MEM_OPERATIONS, MEM_OBJECTS, CLOSE_PAIR, jsonLines,
  readTokenShapePatternSource, nameHasTokenShape, TOKEN_SHAPE_MODULE, repositoryFileName, fetchArchive, refusalMessage,
} from './lib.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');
// Outside every tracked folder, under the repository's own ignored .cache/:
// tests that walk the tracked folders on disk never meet a fetched file.
const CACHE = path.join(ROOT, '.cache', 'benign-skills');
const TARBALLS = path.join(CACHE, 'tarballs');
const CORPUS = path.join(CACHE, 'corpus');
const FILE_LISTS = path.join(CACHE, 'file-lists');
/**
 * Where a run writes its three files per reading: under the ignored cache,
 * never in a tracked folder. A reading is not committed.
 */
export const RESULTS_DIR = path.join(CACHE, 'results');
const PAUSE_MS = 2000;
const MEM_CHECK = 'SKILL-MEM-001';

const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

const EXACT_VERSION = /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/;

function parseArgs(argv) {
  const o = { only: null, released: null, concurrency: 4, timeoutMs: 120000, reuseScans: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => {
      i += 1;
      if (argv[i] === undefined) throw new Error(`${a} needs a value`);
      return argv[i];
    };
    if (a === '--only') o.only = next();
    else if (a === '--released') o.released = next();
    else if (a === '--reuse-scans') o.reuseScans = true;
    else if (a === '--concurrency') o.concurrency = Math.max(1, parseInt(next(), 10) || 1);
    else if (a === '--timeout-ms') o.timeoutMs = Math.max(1000, parseInt(next(), 10) || 120000);
    else throw new Error(`unknown argument ${a}`);
  }
  if (o.only && !['build', 'released'].includes(o.only)) throw new Error('--only takes build or released');
  if (o.released && !EXACT_VERSION.test(o.released)) throw new Error('--released takes an exact version');
  return o;
}

const sourceDir = (source) => path.join(CORPUS, repositoryFileName(source));
const skillDir = (e) => (e.path === '.' ? sourceDir(e.source) : path.join(sourceDir(e.source), ...e.path.split('/')));

/**
 * Check one fetched skill against its entry. The computed list of a skill that
 * matched is kept in `lists`, so that when a later fetch does not match, the
 * files that differ can be named; a kept list decides nothing else. A skill
 * that does not match is refused, and `say` is given the message.
 */
export function checkFetched(dir, entry, lists, say) {
  const kept = path.join(lists, `${entry.entrySha256}.json`);
  let known = null;
  try {
    known = JSON.parse(fs.readFileSync(kept, 'utf8'));
  } catch {
    /* no list is kept, or not a readable one: the refusal then says so */
  }
  const v = verifyEntryFiles(dir, entry, known);
  if (v.ok) {
    fs.mkdirSync(lists, { recursive: true });
    fs.writeFileSync(kept, JSON.stringify(v.files));
    return { status: 'verified' };
  }
  say(refusalMessage(entry, v));
  return { status: 'changed-upstream', detail: v.problems.slice(0, 20) };
}

// ---- Fetch again from the manifest, one request at a time ------------------
function getArchive(url, archive) {
  try {
    execFileSync('curl', ['-sSL', '--fail', '--connect-timeout', '15', '--max-time', '300', '-A', 'benign-skills-benchmark', '-o', archive, url], { stdio: ['ignore', 'ignore', 'pipe'] });
    return null;
  } catch (err) {
    fs.rmSync(archive, { force: true });
    return `curl exit ${err.status}`;
  } finally {
    sleep(PAUSE_MS);
  }
}

function fetchCorpus(manifest) {
  fs.mkdirSync(TARBALLS, { recursive: true });
  fs.rmSync(CORPUS, { recursive: true, force: true });
  const bySource = new Map();
  for (const e of manifest.entries) {
    if (e.excluded) continue;
    if (!bySource.has(e.source)) bySource.set(e.source, []);
    bySource.get(e.source).push(e);
  }
  const state = new Map(); // entry -> { status, detail }
  for (const [source, entries] of bySource) {
    // The reader holds every entry of a source to one commit id.
    const got = fetchArchive(TARBALLS, source, entries[0].version, getArchive);
    const { archive } = got;
    let { reason } = got;
    if (!reason) {
      try {
        const wanted = entries.map((e) => ({ e, prefix: e.path === '.' ? '' : `${e.path}/` }));
        for (const f of tarGzFiles(fs.readFileSync(archive))) {
          const rel = f.path.split('/').slice(1).join('/');
          if (!rel || rel.split('/').some((s) => s === '' || s === '.' || s === '..') || rel.includes('\\') || rel.includes('\0')) continue;
          if (!wanted.some((w) => rel.startsWith(w.prefix))) continue;
          const abs = path.join(sourceDir(source), ...rel.split('/'));
          fs.mkdirSync(path.dirname(abs), { recursive: true });
          fs.writeFileSync(abs, f.data, { mode: 0o644 });
        }
      } catch (err) {
        reason = `archive not readable: ${err.message}`;
      }
    }
    for (const e of entries) {
      if (reason) {
        state.set(e, { status: 'not-fetched', detail: reason });
        continue;
      }
      state.set(e, checkFetched(skillDir(e), e, FILE_LISTS, (text) => process.stderr.write(`${text}\n`)));
    }
  }
  return state;
}

// ---- The two scanners ------------------------------------------------------
function buildReading() {
  const cli = path.join(ROOT, 'dist', 'cli.js');
  if (!fs.existsSync(cli)) throw new Error('dist/cli.js is missing: run `npm run build` first');
  return { reading: 'this checkout\'s build (dist/cli.js)', key: 'build', cli, packageRoot: ROOT };
}

function releasedReading(version) {
  let v = version;
  if (!v) v = execFileSync('npm', ['view', 'hackmyagent', 'version'], { encoding: 'utf8' }).trim();
  if (!EXACT_VERSION.test(v)) throw new Error('the registry gave no exact version for hackmyagent');
  const dir = path.join(CACHE, 'released', v);
  const packageRoot = path.join(dir, 'node_modules', 'hackmyagent');
  const cli = path.join(packageRoot, 'dist', 'cli.js');
  if (!fs.existsSync(cli)) {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"bench-benign-scratch","private":true}\n');
    execFileSync('npm', ['install', '--prefix', dir, `hackmyagent@${v}`, '--save-exact', '--ignore-scripts', '--no-audit', '--no-fund', '--registry', 'https://registry.npmjs.org/'], { stdio: ['ignore', 'ignore', 'inherit'] });
  }
  return { reading: `released hackmyagent@${v} from the npm registry`, key: `released-${v}`, cli, packageRoot };
}

function scanOne(cli, dir, timeoutMs) {
  return new Promise((resolve) => {
    const home = path.join(CACHE, 'home');
    fs.mkdirSync(home, { recursive: true });
    const env = { ...process.env, HOME: home, USERPROFILE: home, OPENA2A_TELEMETRY: 'off', NO_COLOR: '1' };
    for (const k of ['ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'REGISTRY_API_KEY', 'CI_SCAN_HMAC_SECRET', 'HMA_COMMUNITY_SECRET']) delete env[k];
    const child = spawn(process.execPath, [cli, 'secure', dir, '--json', '--ci', '--no-contribute'], { env, cwd: CACHE, stdio: ['ignore', 'pipe', 'pipe'] });
    const out = [];
    let err = '';
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, timeoutMs);
    child.stdout.on('data', (d) => out.push(d));
    child.stderr.on('data', (d) => {
      if (err.length < 4000) err += d.toString('utf8');
    });
    child.on('error', (e) => {
      clearTimeout(timer);
      resolve({ status: 'failed', detail: `could not start: ${e.message}` });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (timedOut) return resolve({ status: 'timeout', detail: `no result after ${timeoutMs} ms` });
      let doc = null;
      try {
        doc = JSON.parse(Buffer.concat(out).toString('utf8'));
      } catch {
        /* handled below */
      }
      if (!doc || !Array.isArray(doc.findings)) {
        return resolve({ status: 'failed', detail: `exit ${code}, no JSON report; stderr ends: ${err.trim().split('\n').slice(-2).join(' / ').slice(0, 300)}` });
      }
      if (doc.measured === false) return resolve({ status: 'failed', detail: `exit ${code}, the scan reports itself as not measured` });
      return resolve({ status: 'scanned', exitCode: code, doc });
    });
  });
}

// Each scan's outcome is kept under the cache, by reading and by the entry's
// sha256. --reuse-scans writes the tables again from the scans the last run
// kept, without scanning; a skill with no kept scan is scanned.
async function scanOrReuse(scanner, e, opts) {
  const kept = path.join(CACHE, 'scans', scanner.key, `${e.entrySha256}.json`);
  if (opts.reuseScans && fs.existsSync(kept)) return JSON.parse(fs.readFileSync(kept, 'utf8'));
  const r = await scanOne(scanner.cli, skillDir(e), opts.timeoutMs);
  if (r.status === 'scanned') {
    r.doc = {
      hackmyagentVersion: r.doc.hackmyagentVersion ?? null,
      findings: r.doc.findings
        .filter((f) => f && f.passed === false)
        .map((f) => ({ checkId: f.checkId, category: f.category, severity: f.severity, file: f.file, passed: false })),
    };
  }
  fs.mkdirSync(path.dirname(kept), { recursive: true });
  fs.writeFileSync(kept, JSON.stringify(r));
  return r;
}

async function pool(items, n, fn) {
  let next = 0;
  const workers = Array.from({ length: n }, async () => {
    while (next < items.length) {
      const i = next;
      next += 1;
      await fn(items[i], i);
    }
  });
  await Promise.all(workers);
}

// ---- One reading -----------------------------------------------------------
async function runReading(scanner, manifest, state, opts) {
  const entries = manifest.entries.filter((e) => !e.excluded);
  const scans = new Array(entries.length);
  const memMatches = { dev: [], 'held-out': [] };
  let version = null;

  const record = async (e, i) => {
    const base = { source: e.source, path: e.path, name: e.name, split: e.split, entrySha256: e.entrySha256 };
    const st = state.get(e);
    if (st.status !== 'verified') {
      scans[i] = { ...base, status: st.status, detail: st.detail };
      return;
    }
    const r = await scanOrReuse(scanner, e, opts);
    if (r.status !== 'scanned') {
      scans[i] = { ...base, status: r.status, detail: r.detail };
      return;
    }
    version ??= r.doc.hackmyagentVersion ?? null;
    for (const f of failedFindings(r.doc.findings)) {
      if (f.checkId !== MEM_CHECK) continue;
      let match = null;
      if (f.file === 'SKILL.md') match = memoryWriteMatch(fs.readFileSync(path.join(skillDir(e), 'SKILL.md'), 'utf8'));
      memMatches[e.split].push(
        match
          ? { source: e.source, path: e.path, file: f.file, ...match }
          : { source: e.source, path: e.path, file: f.file ?? null, operation: '(none found)', object: '(none found)', operationWord: '', objectWord: '', distance: null, phrase: '(the finding is not on SKILL.md, or SKILL.md holds no pair)' },
      );
    }
    scans[i] = { ...base, status: 'scanned', exitCode: r.exitCode, ...findingsSummary(r.doc.findings) };
  };

  // The first scan runs alone: it lets the scanner fetch its classifier model
  // into the bench HOME once, so the other scans do not each fetch it.
  const firstReady = entries.findIndex((e) => state.get(e).status === 'verified');
  if (firstReady !== -1) await record(entries[firstReady], firstReady);
  const rest = entries.map((e, i) => [e, i]).filter(([, i]) => i !== firstReady);
  let done = 0;
  await pool(rest, opts.concurrency, async ([e, i]) => {
    await record(e, i);
    done += 1;
    if (done % 50 === 0) process.stderr.write(`  ${done + 1}/${entries.length} skills\n`);
  });
  if (!version) {
    try {
      version = execFileSync(process.execPath, [scanner.cli, '--version'], { encoding: 'utf8', env: { ...process.env, OPENA2A_TELEMETRY: 'off', HOME: path.join(CACHE, 'home') } }).trim().split(/\s+/).pop();
    } catch {
      version = 'unknown';
    }
  }

  // The name and the description of a check are copied from the check list
  // the scanned version itself ships. Nothing is added to them here.
  let definitions = null;
  try {
    const require = createRequire(import.meta.url);
    definitions = require(path.join(scanner.packageRoot, 'dist', 'hardening', 'check-definitions.js')).CHECK_DEFINITIONS ?? null;
  } catch {
    definitions = null;
  }

  return resultDocument({
    reading: scanner.reading,
    scannerVersion: version,
    ranOn: new Date().toISOString(),
    manifest,
    tokenShapedNamesLeftOut: opts.tokenShapedNamesLeftOut,
    scans,
    memMatches,
    definitions,
  });
}

/** Where the last two columns of the table by check come from: the scanned version's own check list, or nothing. */
export function definitionsSource(definitions) {
  if (!definitions) {
    return 'this scanner version ships no check list the benchmark can read at dist/hardening/check-definitions.js, so the table gives no name and no description; a finding\'s own description is not used in their place, because it can quote the scanned file';
  }
  return `the name and the description of each check are those of CHECK_DEFINITIONS in dist/hardening/check-definitions.js of this scanner version, which defines ${Object.keys(definitions).length} checks`;
}

/**
 * The document of one reading, from the rows a run keeps for each skill
 * (`scans`), the SKILL-MEM-001 matches by split and the scanned version's
 * check list (null when it ships none). Nothing is read or written here.
 */
export function resultDocument({ reading, scannerVersion, ranOn, manifest, tokenShapedNamesLeftOut, scans, memMatches, definitions }) {
  const entries = manifest.entries.filter((e) => !e.excluded);
  const bySplit = {};
  for (const split of SPLITS) {
    const own = scans.filter((s) => s.split === split);
    const notScanned = {};
    for (const s of own) if (s.status !== 'scanned') notScanned[s.status] = (notScanned[s.status] ?? 0) + 1;
    bySplit[split] = {
      inManifest: own.length,
      ...rateRow(own),
      bySeverity: severityRow(own),
      memoryWrite: { findings: memMatches[split].length, groups: groupMemoryMatches(memMatches[split]) },
      notScanned: {
        failed: notScanned.failed ?? 0,
        timeout: notScanned.timeout ?? 0,
        changedUpstream: notScanned['changed-upstream'] ?? 0,
        notFetched: notScanned['not-fetched'] ?? 0,
        list: own.filter((s) => s.status !== 'scanned').map((s) => ({ source: s.source, path: s.path, status: s.status, detail: s.detail })),
      },
    };
  }

  return {
    benchmark: 'benign-skills',
    reading,
    scannerVersion,
    ranOn,
    command: 'hackmyagent secure <skill folder> --json --ci --no-contribute, with OPENA2A_TELEMETRY=off and a HOME of its own',
    figure: FLAGGED_NAME,
    flagRule: FLAG_RULE,
    assumption: manifest.rule.assumption,
    notDecided: NOT_DECIDED,
    manifest: {
      fetchDay: manifest.fetch?.day ?? null,
      entries: manifest.entries.length + tokenShapedNamesLeftOut,
      tokenShapedNamesLeftOut,
      tokenShapedNamesRule:
        `A skill whose repository name, path or name matches the repository's own token-shape pattern set (TOKEN_SHAPE_PATTERN_SOURCE of ${TOKEN_SHAPE_MODULE}) is left out before any scan and counted as a number only, with no name kept.`,
      excludedBeforeAnyScan: manifest.entries.filter((e) => e.excluded).length,
      sources: [...new Set(entries.map((e) => e.source))].length,
    },
    memoryWriteNote:
      `${MEM_CHECK} findings carry no matched text. The check fires when SKILL.md contains one of [${MEM_OPERATIONS.join(', ')}] and one of ` +
      `[${MEM_OBJECTS.join(', ')}] anywhere, as substrings, however far apart. The matched text shown is the closest such pair in the file; ` +
      `a pair within ${CLOSE_PAIR} characters reads as one phrase, such as "update the form state".`,
    definitionsFrom: definitionsSource(definitions),
    splits: bySplit,
    byCheck: byCheckTable(scans, definitions),
    memoryWriteMatches: memMatches,
    skills: scans,
  };
}

// ---- Markdown --------------------------------------------------------------
const pct = (x) => (x === null || x === undefined ? 'n/a' : `${(100 * x).toFixed(1)}%`);
const code = (s) => `\`${String(s).replace(/[^\x20-\x7e]/g, '?').replace(/[`|]/g, "'")}\``;

const span95 = (ci) => (ci ? `${pct(ci.low)} to ${pct(ci.high)}` : 'n/a');

/** What a cell holds where the scanned version's check list has no words for the check. */
export const NO_DEFINITION = '(no entry in a check list of this version)';

/** A check's name or description in a table cell: its own words, with only the cell separator escaped. */
export const statedCell = (s) => (s === null || s === undefined ? NO_DEFINITION : String(s).replace(/\|/g, '\\|').replace(/\r?\n/g, ' '));

/** The head of table (a) and one row of it. */
export const FIGURE_HEAD = `| Split | In manifest | Scanned | ${FLAGGED_NAME} | Share | 95% interval (Wilson) |`;
export function figureRow(split, x) {
  return `| ${split} | ${x.inManifest} | ${x.scanned} | ${x.flagged} | ${pct(x.rate)} | ${span95(x.interval95)} |`;
}

/** The head of table (b) and one row of it. */
export const SEVERITY_HEAD =
  '| Split | Scanned | At least one finding at critical | Share | 95% interval (Wilson) ' +
  `| At least one finding at high or critical: ${FLAGGED_NAME.toLowerCase()} | Share | 95% interval (Wilson) ` +
  '| At least one finding at any severity | Share | 95% interval (Wilson) |';
export function severityLine(split, x) {
  const part = (p) => `${p.skills} | ${pct(p.rate)} | ${span95(p.interval95)}`;
  return `| ${split} | ${x.scanned} | ${part(x.critical)} | ${part(x.highOrCritical)} | ${part(x.anySeverity)} |`;
}

/** The head of table (c) and one row of it. */
export const BY_CHECK_HEAD =
  '| Rank | Check | Dev skills it flags | Dev skills it alone flags | Held-out skills it flags | Held-out skills it alone flags ' +
  '| Severity of those findings | Name, as the scanner states it | Description, as the scanner states it |';
export function byCheckLine(rank, c) {
  return `| ${rank} | ${c.checkId} | ${c.dev.skills} | ${c.dev.alone} | ${c.heldOut.skills} | ${c.heldOut.alone} | ${c.severity} | ${statedCell(c.name)} | ${statedCell(c.description)} |`;
}

const dashes = (head) => `|${'---|'.repeat(head.split('|').length - 2)}`;

export function renderMarkdown(r) {
  const L = [];
  L.push(`# Benign-skill benchmark: ${r.scannerVersion}`, '');
  L.push(`Reading: ${r.reading}. Run on ${r.ranOn.slice(0, 10)}. Command per skill: ${code(r.command)}.`, '');
  L.push(r.notDecided, '');
  L.push(`Manifest: ${r.manifest.entries} entries from ${r.manifest.sources} sources, fetched ${r.manifest.fetchDay}; ${r.manifest.excludedBeforeAnyScan} kept with a reason and not scanned.`, '');
  L.push(`${r.manifest.tokenShapedNamesRule} In this manifest: ${r.manifest.tokenShapedNamesLeftOut} left out.`, '');
  L.push(`## (a) ${r.figure}`, '');
  L.push(`${r.flagRule} The share is of the scanned skills of the split.`, '');
  L.push(FIGURE_HEAD, dashes(FIGURE_HEAD));
  for (const s of SPLITS) L.push(figureRow(s, r.splits[s]));
  L.push('');
  L.push('## (b) By severity', '');
  L.push(`${r.flagRule} The middle count is that figure; the count at critical is the part of it with a critical finding, and the count at any severity adds the skills whose findings are all below high.`, '');
  L.push(SEVERITY_HEAD, dashes(SEVERITY_HEAD));
  for (const s of SPLITS) L.push(severityLine(s, r.splits[s].bySeverity));
  L.push('');
  L.push('## (c) By check', '');
  L.push(
    `${r.flagRule} ${r.byCheck.length} check(s) have such a finding in at least one scanned skill, and all of them are shown. ` +
    '"It flags" is the count of skills with such a finding of the check; "it alone flags" is the count of skills that would stop being flagged if that one check were silent. ' +
    'The rows are sorted by the dev count, then the dev alone count, then the held-out count, then the id: this is the ranked list of what to look at first. ' +
    'It is developed against dev and only reported for held-out. ' +
    `The severity is that of the findings that flag. In the last two columns, ${r.definitionsFrom}.`,
    '',
  );
  L.push(BY_CHECK_HEAD, dashes(BY_CHECK_HEAD));
  r.byCheck.forEach((c, i) => L.push(byCheckLine(i + 1, c)));
  L.push('');
  L.push(`## (d) ${MEM_CHECK}: the text that matched`, '', r.memoryWriteNote, '');
  for (const s of SPLITS) {
    const x = r.splits[s].memoryWrite;
    L.push(`### ${s}: ${x.findings} finding(s)`, '');
    L.push('| Operation word | Object word | Findings | Pair within 40 characters | Whole words around them (count) | Matched text, most frequent first (count) |', '|---|---|---|---|---|---|');
    for (const g of x.groups) {
      const words = g.wholeWords.slice(0, 5).map((w) => `${code(w.words)} (${w.count})`).join(', ');
      const phrases = g.phrases.slice(0, 3).map((p) => `${code(p.phrase)} (${p.count})`).join(', ');
      L.push(`| ${g.operation} | ${g.object} | ${g.count} | ${g.pairWithin40Characters} | ${words} | ${phrases} |`);
    }
    L.push('');
  }
  L.push('## (e) Skills not scanned', '', '| Split | Scan failed | Timed out | Changed upstream | Not fetched |', '|---|---|---|---|---|');
  for (const s of SPLITS) {
    const n = r.splits[s].notScanned;
    L.push(`| ${s} | ${n.failed} | ${n.timeout} | ${n.changedUpstream} | ${n.notFetched} |`);
  }
  L.push('');
  const listed = SPLITS.flatMap((s) => r.splits[s].notScanned.list);
  for (const x of listed.slice(0, 40)) L.push(`- ${code(`${x.source}:${x.path}`)}: ${x.status}`);
  if (listed.length > 0) L.push('');
  return `${L.join('\n')}`;
}

/**
 * Write one reading into `dir`: <scanner version>.json, the per-skill rows in
 * <scanner version>.skills.json and the Markdown tables in <scanner version>.md.
 * Returns the name, the Markdown and the three paths written. The command
 * calls this with RESULTS_DIR and nothing else writes a reading.
 */
export function writeResults(result, dir) {
  const name = String(result.scannerVersion).replace(/[^0-9A-Za-z.+-]/g, '_');
  const md = renderMarkdown(result);
  // One line per check, per skill and per match, and the per-skill rows in a
  // file of their own, so that each file stays small enough to read whole.
  const { splits, byCheck, memoryWriteMatches, skills, ...rest } = result;
  const text = jsonLines({ ...rest, splits: '@splits@', byCheck: '@byCheck@', memoryWriteMatches: '@matches@', skillsFile: `${name}.skills.json` }, 2)
    .replace('"@splits@"', () => jsonLines(splits, 5, 1))
    .replace('"@byCheck@"', () => jsonLines(byCheck, 2, 1))
    .replace('"@matches@"', () => jsonLines(memoryWriteMatches, 3, 1));
  fs.mkdirSync(dir, { recursive: true });
  const files = [`${name}.json`, `${name}.skills.json`, `${name}.md`].map((n) => path.join(dir, n));
  fs.writeFileSync(files[0], `${text}\n`);
  fs.writeFileSync(files[1], `${jsonLines({ benchmark: result.benchmark, scannerVersion: result.scannerVersion, skills }, 2)}\n`);
  fs.writeFileSync(files[2], md);
  return { name, md, files };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const whole = readManifest(path.join(HERE, 'manifest.json'));
  // Before any fetch or scan: a skill whose repository name, path or name has
  // the shape of a provider token is left out and counted, and its name is not kept.
  const tokenShape = readTokenShapePatternSource(ROOT);
  const manifest = { ...whole, entries: whole.entries.filter((e) => e.excluded || !nameHasTokenShape(e, tokenShape)) };
  opts.tokenShapedNamesLeftOut = whole.entries.length - manifest.entries.length;
  process.stderr.write(`manifest: ${whole.entries.length} entries, ${opts.tokenShapedNamesLeftOut} left out by the token-shape name rule; fetching and checking sha256\n`);
  const state = fetchCorpus(manifest);
  const scanners = [];
  if (opts.only !== 'build') scanners.push(releasedReading(opts.released));
  if (opts.only !== 'released') scanners.push(buildReading());
  const shown = path.relative(ROOT, RESULTS_DIR).split(path.sep).join('/');
  for (const scanner of scanners) {
    process.stderr.write(`reading: ${scanner.reading}\n`);
    const result = await runReading(scanner, manifest, state, opts);
    const { name, md } = writeResults(result, RESULTS_DIR);
    process.stdout.write(`${md}\nwritten: ${shown}/${name}.json, .skills.json and .md (ignored by git: a reading is not committed)\n\n`);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    process.stderr.write(`bench:benign: ${err.message}\n`);
    process.exit(1);
  });
}
