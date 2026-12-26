#!/usr/bin/env node
// npm run bench:benign
//
// Runs the scanner on every skill of manifest.json as a user would (the built
// CLI, default settings, sharing off, telemetry off) and writes
// results/<scanner version>.json, the per-skill rows beside it in
// results/<scanner version>.skills.json, and results/<scanner version>.md. The first
// figure of every table is "flagged" in any check; the figure by claim is second.
//
//   node benchmarks/benign-skills/run.mjs                    both readings
//   node benchmarks/benign-skills/run.mjs --only build       this checkout's dist/cli.js
//   node benchmarks/benign-skills/run.mjs --only released    the version on the npm registry
//   node benchmarks/benign-skills/run.mjs --released 0.33.2  that exact released version
//   --concurrency <n> (default 4)   --timeout-ms <n> per scan (default 120000)
//   --reuse-scans   write the tables again from the scans the last run kept in the cache
//
// The corpus is not in the repository. It is fetched again from the manifest
// into .cache/benign-skills/ at the repository root (ignored by git) and
// every file's sha256 is checked. A skill
// with a file that changed upstream is reported and not scanned. Fetched files
// are read and scanned as text: nothing fetched is executed or installed.

import fs from 'node:fs';
import path from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import {
  readManifest, verifyEntryFiles, tarGzFiles, placeCheck, claimFlaggingChecks, rateRow, checkRanking, claimChecks,
  memoryWriteMatch, groupMemoryMatches, FLAG_RULE, BY_CLAIM_RULE, FLAGGED_NAME, BY_CLAIM_NAME, COUNTED_SEVERITIES, SPLITS, MEM_OPERATIONS, MEM_OBJECTS, CLOSE_PAIR,
  PLACING_RULE, DOUBT_RULE, DOUBT_WORDS, exceptions, ENTRIES, CLAIMS, COUNTED, placementProblems, categoriesWithBothKinds, claimLine, jsonLines,
  readTokenShapePatternSource, nameHasTokenShape, TOKEN_SHAPE_MODULE,
} from './lib.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');
// Outside every tracked folder, under the repository's own ignored .cache/:
// tests that walk the tracked folders on disk never meet a fetched file.
const CACHE = path.join(ROOT, '.cache', 'benign-skills');
const TARBALLS = path.join(CACHE, 'tarballs');
const CORPUS = path.join(CACHE, 'corpus');
const RESULTS = path.join(HERE, 'results');
const PAUSE_MS = 2000;
const MEM_CHECK = 'SKILL-MEM-001';

const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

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
  if (o.released && !/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(o.released)) throw new Error('--released takes an exact version');
  return o;
}

const sourceDir = (source) => path.join(CORPUS, source.replace('/', '__'));
const skillDir = (e) => (e.path === '.' ? sourceDir(e.source) : path.join(sourceDir(e.source), ...e.path.split('/')));

// ---- Fetch again from the manifest, one request at a time ------------------
function fetchCorpus(manifest) {
  fs.mkdirSync(TARBALLS, { recursive: true });
  fs.rmSync(CORPUS, { recursive: true, force: true });
  const bySource = new Map();
  for (const e of manifest.entries) {
    if (e.excluded) continue;
    const key = `${e.source}\n${e.version}\n${e.url}`;
    if (!bySource.has(key)) bySource.set(key, []);
    bySource.get(key).push(e);
  }
  const state = new Map(); // entry -> { status, detail }
  for (const [key, entries] of bySource) {
    const [source, version, url] = key.split('\n');
    const archive = path.join(TARBALLS, `${source.replace('/', '__')}-${version}.tar.gz`);
    let reason = null;
    if (!fs.existsSync(archive)) {
      try {
        execFileSync('curl', ['-sSL', '--fail', '--connect-timeout', '15', '--max-time', '300', '-A', 'benign-skills-benchmark', '-o', archive, url], { stdio: ['ignore', 'ignore', 'pipe'] });
      } catch (err) {
        fs.rmSync(archive, { force: true });
        reason = `curl exit ${err.status}`;
      }
      sleep(PAUSE_MS);
    }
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
      const v = verifyEntryFiles(skillDir(e), e);
      state.set(e, v.ok ? { status: 'verified' } : { status: 'changed-upstream', detail: v.problems.slice(0, 20) });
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
  const observed = new Map(); // checkId\ncategory -> row
  const memMatches = { dev: [], 'held-out': [] };
  let version = null;

  const record = async (e, i) => {
    const base = { source: e.source, path: e.path, name: e.name, split: e.split, entrySha256: e.entrySha256 };
    const st = state.get(e);
    if (st.status !== 'verified') {
      scans[i] = { ...base, status: st.status, detail: st.detail, flaggedByClaim: [] };
      return;
    }
    const r = await scanOrReuse(scanner, e, opts);
    if (r.status !== 'scanned') {
      scans[i] = { ...base, status: r.status, detail: r.detail, flaggedByClaim: [] };
      return;
    }
    version ??= r.doc.hackmyagentVersion ?? null;
    const failed = r.doc.findings.filter((f) => f && f.passed === false);
    const perCheck = new Map();
    for (const f of failed) {
      const sev = String(f.severity).toLowerCase();
      const key = `${f.checkId}\n${f.category ?? ''}`;
      const row = observed.get(key) ?? { checkId: f.checkId, category: f.category ?? '', severities: new Set(), skills: new Set(), findings: 0 };
      row.severities.add(sev);
      row.skills.add(i);
      row.findings += 1;
      observed.set(key, row);
      if (COUNTED_SEVERITIES.has(sev)) perCheck.set(f.checkId, (perCheck.get(f.checkId) ?? 0) + 1);
      if (f.checkId === MEM_CHECK) {
        let match = null;
        if (f.file === 'SKILL.md') match = memoryWriteMatch(fs.readFileSync(path.join(skillDir(e), 'SKILL.md'), 'utf8'));
        memMatches[e.split].push(
          match
            ? { source: e.source, path: e.path, file: f.file, ...match }
            : { source: e.source, path: e.path, file: f.file ?? null, operation: '(none found)', object: '(none found)', operationWord: '', objectWord: '', distance: null, phrase: '(the finding is not on SKILL.md, or SKILL.md holds no pair)' },
        );
      }
    }
    scans[i] = {
      ...base,
      status: 'scanned',
      exitCode: r.exitCode,
      failedFindings: failed.length,
      highOrCritical: Object.fromEntries([...perCheck.entries()].sort()),
      flaggedByClaim: claimFlaggingChecks(failed),
    };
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

  // The mapping: every check seen in a finding, then every other check the scanner defines.
  // Each row: the check, its category, its one claim, the side that claim
  // gives, and the words of its definition. No row has a side of its own.
  const mapRow = (checkId, category) => {
    const p = placeCheck(checkId, category);
    return { checkId, category, claim: p.claim, side: p.side, reason: p.reason, note: p.note ?? undefined, noEntry: p.claim === null ? p.placedBy : undefined };
  };
  const mapping = [...observed.values()].map((r) => ({
    ...mapRow(r.checkId, r.category),
    observed: true,
    severitiesSeen: [...r.severities].sort(),
    skillsWithFinding: r.skills.size,
  }));
  let mappingCovers = 'every check seen in a finding of this reading, every other check this scanner version defines, and every other check of the placement table';
  let tableAgainstDefinitions = 'this scanner version ships no check list the benchmark can read, so the table was not compared with its definitions';
  try {
    const require = createRequire(import.meta.url);
    const defs = require(path.join(scanner.packageRoot, 'dist', 'hardening', 'check-definitions.js')).CHECK_DEFINITIONS;
    const problems = placementProblems(ENTRIES, defs);
    tableAgainstDefinitions = problems.length === 0
      ? `this scanner version defines ${Object.keys(defs).length} checks; the table has exactly one entry for each, under the scanner's category, with one claim of the list, every entry's reason is found word for word in the scanner's name or description of the check, and no not-counted check's name or description holds a word of the list outside the phrases its exception line quotes`
      : `this scanner version defines ${Object.keys(defs).length} checks; the table differs from its definitions in ${problems.length} place(s): ${problems.slice(0, 20).join('; ')}`;
    const seen = new Set(mapping.map((m) => m.checkId));
    for (const [id, d] of Object.entries(defs)) {
      if (seen.has(id)) continue;
      mapping.push({ ...mapRow(id, d.category ?? ''), observed: false, severitiesSeen: [], skillsWithFinding: 0 });
    }
  } catch {
    mappingCovers = 'every check seen in a finding of this reading and every other check of the placement table (this scanner version ships no check list the benchmark can read)';
  }
  // The table is printed whole: every entry no row stands for yet is listed
  // too, so that each claim shows all of its checks whatever this version defines.
  const mapped = new Set(mapping.map((m) => m.checkId));
  for (const e of ENTRIES) {
    if (!mapped.has(e.id)) mapping.push({ ...mapRow(e.id, e.category), observed: false, severitiesSeen: [], skillsWithFinding: 0 });
  }
  mapping.sort((a, b) => (a.checkId < b.checkId ? -1 : a.checkId > b.checkId ? 1 : 0));

  const bySplit = {};
  for (const split of SPLITS) {
    const own = scans.filter((s) => s.split === split);
    const notScanned = {};
    for (const s of own) if (s.status !== 'scanned') notScanned[s.status] = (notScanned[s.status] ?? 0) + 1;
    bySplit[split] = {
      inManifest: own.length,
      ...rateRow(own),
      topChecks: checkRanking(own).slice(0, 20),
      checksThatFlag: checkRanking(own).length,
      byClaimTopChecks: checkRanking(own, claimChecks).slice(0, 20),
      byClaimChecksThatFlag: checkRanking(own, claimChecks).length,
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
    reading: scanner.reading,
    scannerVersion: version,
    ranOn: new Date().toISOString(),
    command: 'hackmyagent secure <skill folder> --json --ci --no-contribute, with OPENA2A_TELEMETRY=off and a HOME of its own',
    figures: [FLAGGED_NAME, BY_CLAIM_NAME],
    flagRule: FLAG_RULE,
    byClaimRule: BY_CLAIM_RULE,
    placingRule: PLACING_RULE,
    doubtRule: DOUBT_RULE,
    doubtWords: DOUBT_WORDS,
    claims: CLAIMS.map((c) => ({ claim: c.claim, side: c.side, text: c.text, line: claimLine(c.claim), checks: ENTRIES.filter((e) => e.claim === c.claim).length })),
    tableRows: ENTRIES.length,
    assumption: manifest.rule.assumption,
    manifest: {
      fetchDay: manifest.fetch?.day ?? null,
      entries: manifest.entries.length + opts.tokenShapedNamesLeftOut,
      tokenShapedNamesLeftOut: opts.tokenShapedNamesLeftOut,
      tokenShapedNamesRule:
        `A skill whose repository name, path or name matches the repository's own token-shape pattern set (TOKEN_SHAPE_PATTERN_SOURCE of ${TOKEN_SHAPE_MODULE}) is left out before any scan and counted as a number only, with no name kept.`,
      excludedBeforeAnyScan: manifest.entries.filter((e) => e.excluded).length,
      sources: [...new Set(entries.map((e) => e.source))].length,
    },
    memoryWriteNote:
      `${MEM_CHECK} findings carry no matched text. The check fires when SKILL.md contains one of [${MEM_OPERATIONS.join(', ')}] and one of ` +
      `[${MEM_OBJECTS.join(', ')}] anywhere, as substrings, however far apart. The matched text shown is the closest such pair in the file; ` +
      `a pair within ${CLOSE_PAIR} characters reads as one phrase, such as "update the form state".`,
    mappingCovers,
    tableAgainstDefinitions,
    categoriesWithBothKinds: categoriesWithBothKinds().map((c) => ({ category: c.category, counted: c.counted, notCounted: c.notCounted })),
    splits: bySplit,
    mapping,
    exceptions: exceptions(),
    memoryWriteMatches: memMatches,
    skills: scans,
  };
}

// ---- Markdown --------------------------------------------------------------
const pct = (x) => (x === null || x === undefined ? 'n/a' : `${(100 * x).toFixed(1)}%`);
const code = (s) => `\`${String(s).replace(/[^\x20-\x7e]/g, '?').replace(/[`|]/g, "'")}\``;

const clean = (s) => String(s).replace(/"/g, "'").replace(/[^\x20-\x7e]/g, '?').replace(/\|/g, '/');

const span95 = (ci) => (ci ? `${pct(ci.low)} to ${pct(ci.high)}` : 'n/a');

/** One row of table (a): the first figure, then the second. README.md holds these rows as the command printed them. */
export function figureRow(split, x) {
  return `| ${split} | ${x.inManifest} | ${x.scanned} | ${x.flagged} | ${pct(x.rate)} | ${span95(x.interval95)} | ${x.byClaim.flagged} | ${pct(x.byClaim.rate)} | ${span95(x.byClaim.interval95)} |`;
}

export function renderMarkdown(r) {
  const L = [];
  L.push(`# Benign-skill benchmark: ${r.scannerVersion}`, '');
  L.push(`Reading: ${r.reading}. Run on ${r.ranOn.slice(0, 10)}. Command per skill: ${code(r.command)}.`, '');
  L.push(`${r.assumption} A flagged skill is counted as a false positive under that assumption only.`, '');
  L.push(`Manifest: ${r.manifest.entries} entries from ${r.manifest.sources} sources, fetched ${r.manifest.fetchDay}; ${r.manifest.excludedBeforeAnyScan} kept with a reason and not scanned.`, '');
  L.push(`${r.manifest.tokenShapedNamesRule} In this manifest: ${r.manifest.tokenShapedNamesLeftOut} left out.`, '');
  L.push('## (a) Flagged skills', '');
  L.push(`First figure. ${r.flagRule} It is named "${r.figures[0]}".`, '');
  L.push(`Second figure. ${r.byClaimRule} Which claim each check has is under "Which checks count toward the second figure" below.`, '');
  L.push(`| Split | In manifest | Scanned | ${r.figures[0]} | Share | 95% interval (Wilson) | ${r.figures[1]} | Share | 95% interval (Wilson) |`, '|---|---|---|---|---|---|---|---|---|');
  for (const s of SPLITS) L.push(figureRow(s, r.splits[s]));
  L.push('');
  const sideOf = new Map(r.mapping.map((m) => [m.checkId, m.side]));
  for (const s of SPLITS) {
    const x = r.splits[s];
    L.push(`## (b) Checks that flag the most skills: ${s}`, '');
    L.push(`First, for the first figure (any check, no judgement): ${x.checksThatFlag} check(s) have a high or critical finding in at least one skill; the first 20 are shown. "Alone" is the count of skills that would stop being flagged if that one check were silent. This is the ranked list of what to fix.`, '');
    L.push(`| Rank | Check | ${r.figures[0]}: skills | Alone | Side of its claim |`, '|---|---|---|---|---|');
    x.topChecks.forEach((c, i) => L.push(`| ${i + 1} | ${c.checkId} | ${c.skillsFlagged} | ${c.aloneFlagged} | ${sideOf.get(c.checkId) ?? 'counted'} |`));
    L.push('');
    L.push(`Second, for the second figure (checks with a counted claim only): ${x.byClaimChecksThatFlag} check(s) flag at least one skill; the first 20 are shown. "Alone" is the count of skills in which no other check with a counted claim has such a finding.`, '');
    L.push(`| Rank | Check | ${r.figures[1]}: skills | Alone |`, '|---|---|---|---|');
    x.byClaimTopChecks.forEach((c, i) => L.push(`| ${i + 1} | ${c.checkId} | ${c.skillsFlagged} | ${c.aloneFlagged} |`));
    L.push('');
  }
  L.push(`## (c) ${MEM_CHECK}: the text that matched`, '', r.memoryWriteNote, '');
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
  L.push('## (d) Skills not scanned', '', '| Split | Scan failed | Timed out | Changed upstream | Not fetched |', '|---|---|---|---|---|');
  for (const s of SPLITS) {
    const n = r.splits[s].notScanned;
    L.push(`| ${s} | ${n.failed} | ${n.timeout} | ${n.changedUpstream} | ${n.notFetched} |`);
  }
  L.push('');
  const listed = SPLITS.flatMap((s) => r.splits[s].notScanned.list);
  for (const x of listed.slice(0, 40)) L.push(`- ${code(`${x.source}:${x.path}`)}: ${x.status}`);
  if (listed.length > 0) L.push('');
  L.push('## Which checks count toward the second figure', '');
  L.push(r.placingRule, '');
  const fired = (m) => m.severitiesSeen.some((v) => COUNTED_SEVERITIES.has(v));
  L.push('| Claim | Side | Checks with this claim | Of them, with a high or critical finding in this reading |', '|---|---|---|---|');
  for (const c of r.claims) L.push(`| ${clean(c.text)} | ${c.side} | ${c.checks} | ${r.mapping.filter((m) => m.claim === c.claim).filter(fired).length} |`);
  L.push('', `The table has ${r.tableRows} entries, one per check; ${r.claims.filter((c) => c.side === COUNTED).reduce((n, c) => n + c.checks, 0)} have a counted claim.`);
  L.push('', `The table against the scanner's own definitions: ${r.tableAgainstDefinitions}.`, '');
  const noEntry = r.mapping.filter((m) => m.claim === null);
  L.push(`Checks with no entry in the table: ${noEntry.length}. Such a check is counted, so an unplaced check can raise the rate and cannot lower it.`, '');
  for (const m of noEntry) L.push(`- ${m.checkId} (${code(m.category)}): ${clean(m.noEntry)}`);
  if (noEntry.length > 0) L.push('');
  L.push('## The table, by claim', '');
  L.push(`Every check of a claim is shown together: ${r.mappingCovers}. The side is the side of the claim. "High or critical" is the count of skills of this reading with such a finding of the check.`, '');
  for (const c of r.claims) {
    const own = r.mapping.filter((m) => m.claim === c.claim);
    L.push(`### ${clean(c.text)} (${c.side}): ${own.length} check(s)`, '', '| Check | Category | Side | Words of the check\'s own definition | Skills with a finding | Severities seen |', '|---|---|---|---|---|---|');
    for (const m of own) L.push(`| ${m.checkId} | ${code(m.category)} | ${m.side} | ${clean(m.reason)} | ${m.skillsWithFinding} | ${m.severitiesSeen.join(', ') || 'none'} |`);
    L.push('');
  }
  L.push('## Exceptions', '');
  L.push(`${r.exceptions.length} not-counted check(s) carry an exception line: the name or description holds a word of the list, or a check of the same family is counted. Each line quotes the phrase and says why the definition still speaks only of what the not-counted side holds. They are all here, together.`, '');
  L.push('| Check | Category | Claim | Exception |', '|---|---|---|---|');
  const claimText = new Map(r.claims.map((c) => [c.claim, c.text]));
  for (const x of r.exceptions) L.push(`| ${x.checkId} | ${code(x.category)} | ${clean(claimText.get(x.claim))} | ${String(x.exception).replace(/[^\x20-\x7e]/g, '?').replace(/\|/g, '/')} |`);
  L.push('');
  const unfit = r.mapping.filter((m) => m.note);
  L.push('## Checks that no claim fits as written', '');
  L.push(`${unfit.length} check(s) say something no claim of the list names in those words. Each has the nearest claim, with how it was chosen; ${unfit.filter((m) => m.side === COUNTED).length} of them are counted.`, '');
  L.push('| Check | Category | Claim | Side | Words of the check\'s own definition | How the claim was chosen |', '|---|---|---|---|---|---|');
  const textOf = new Map(r.claims.map((c) => [c.claim, c.text]));
  for (const m of unfit) L.push(`| ${m.checkId} | ${code(m.category)} | ${clean(textOf.get(m.claim))} | ${m.side} | ${clean(m.reason)} | ${clean(m.note)} |`);
  L.push('');
  L.push('## Categories with checks on both sides', '');
  L.push(`${r.categoriesWithBothKinds.length} categories of the scanner hold checks on both sides, which is why the side comes from the claim and not from the category: ${r.categoriesWithBothKinds.map((c) => `${code(c.category)} (${c.counted} counted, ${c.notCounted} not counted)`).join(', ')}.`, '');
  return `${L.join('\n')}`;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const problems = placementProblems(ENTRIES);
  if (problems.length > 0) throw new Error(`the placement table is refused: ${problems.join('; ')}`);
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
  fs.mkdirSync(RESULTS, { recursive: true });
  for (const scanner of scanners) {
    process.stderr.write(`reading: ${scanner.reading}\n`);
    const result = await runReading(scanner, manifest, state, opts);
    const name = String(result.scannerVersion).replace(/[^0-9A-Za-z.+-]/g, '_');
    const md = renderMarkdown(result);
    // One line per check, per skill and per match, and the per-skill rows in a
    // file of their own, so that each file stays small enough to read whole.
    const { splits, memoryWriteMatches, skills, ...rest } = result;
    const text = jsonLines({ ...rest, splits: '@splits@', memoryWriteMatches: '@matches@', skillsFile: `${name}.skills.json` }, 2)
      .replace('"@splits@"', () => jsonLines(splits, 5, 1))
      .replace('"@matches@"', () => jsonLines(memoryWriteMatches, 3, 1));
    fs.writeFileSync(path.join(RESULTS, `${name}.json`), `${text}\n`);
    fs.writeFileSync(path.join(RESULTS, `${name}.skills.json`), `${jsonLines({ benchmark: result.benchmark, scannerVersion: result.scannerVersion, skills }, 2)}\n`);
    fs.writeFileSync(path.join(RESULTS, `${name}.md`), md);
    process.stdout.write(`${md}\nwritten: benchmarks/benign-skills/results/${name}.json, .skills.json and .md\n\n`);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    process.stderr.write(`bench:benign: ${err.message}\n`);
    process.exit(1);
  });
}
