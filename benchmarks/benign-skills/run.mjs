#!/usr/bin/env node
// npm run bench:benign
//
// Runs the scanner on every skill of manifest.json as a user would (the built
// CLI, default settings, sharing off, telemetry off) and writes
// results/<scanner version>.json and results/<scanner version>.md.
//
//   node benchmarks/benign-skills/run.mjs                    both readings
//   node benchmarks/benign-skills/run.mjs --only build       this checkout's dist/cli.js
//   node benchmarks/benign-skills/run.mjs --only released    the version on the npm registry
//   node benchmarks/benign-skills/run.mjs --released 0.33.2  that exact released version
//   --concurrency <n> (default 4)   --timeout-ms <n> per scan (default 120000)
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
  readManifest, verifyEntryFiles, tarGzFiles, placeCheck, flaggingChecks, rateRow, checkRanking,
  memoryWriteMatch, groupMemoryMatches, FLAG_RULE, COUNTED_SEVERITIES, SPLITS, MEM_OPERATIONS, MEM_OBJECTS, CLOSE_PAIR,
  PLACING_RULE, UPPER_BOUND_RULE, JUDGEMENT_NOTE, ENTRIES, CLAIMS, ADDED_CLAIMS, COUNTED, placementProblems, entriesByClaim, claimText,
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
  const o = { only: null, released: null, concurrency: 4, timeoutMs: 120000 };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => {
      i += 1;
      if (argv[i] === undefined) throw new Error(`${a} needs a value`);
      return argv[i];
    };
    if (a === '--only') o.only = next();
    else if (a === '--released') o.released = next();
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
  return { reading: 'this checkout\'s build (dist/cli.js)', cli, packageRoot: ROOT };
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
  return { reading: `released hackmyagent@${v} from the npm registry`, cli, packageRoot };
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
      scans[i] = { ...base, status: st.status, detail: st.detail, flaggedBy: [], anyHighOrCritical: [] };
      return;
    }
    const r = await scanOne(scanner.cli, skillDir(e), opts.timeoutMs);
    if (r.status !== 'scanned') {
      scans[i] = { ...base, status: r.status, detail: r.detail, flaggedBy: [], anyHighOrCritical: [] };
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
      flaggedBy: flaggingChecks(failed),
      anyHighOrCritical: [...perCheck.keys()].sort(),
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
  const mapping = [...observed.values()].map((r) => ({
    checkId: r.checkId,
    category: r.category,
    ...placeCheck(r.checkId, r.category),
    observed: true,
    severitiesSeen: [...r.severities].sort(),
    skillsWithFinding: r.skills.size,
  }));
  let mappingCovers = 'every check seen in a finding of this reading, and every other check this scanner version defines';
  let tableAgainstDefinitions = 'this scanner version ships no check list the benchmark can read, so the table was not compared with its definitions';
  try {
    const require = createRequire(import.meta.url);
    const defs = require(path.join(scanner.packageRoot, 'dist', 'hardening', 'check-definitions.js')).CHECK_DEFINITIONS;
    const problems = placementProblems(ENTRIES, defs);
    tableAgainstDefinitions = problems.length === 0
      ? `this scanner version defines ${Object.keys(defs).length} checks; the table has exactly one entry for each, under the scanner's category, with a claim from the closed list, and every entry's reason is found word for word in the scanner's name or description of the check`
      : `this scanner version defines ${Object.keys(defs).length} checks; the table differs from its definitions in ${problems.length} place(s): ${problems.slice(0, 20).join('; ')}`;
    const seen = new Set(mapping.map((m) => m.checkId));
    for (const [id, d] of Object.entries(defs)) {
      if (seen.has(id)) continue;
      mapping.push({ checkId: id, category: d.category ?? '', ...placeCheck(id, d.category), observed: false, severitiesSeen: [], skillsWithFinding: 0 });
    }
  } catch {
    mappingCovers = 'every check seen in a finding of this reading (this scanner version ships no check list the benchmark can read, so checks that never fired are not listed)';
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
      upperBound: { ...rateRow(own, 'anyHighOrCritical'), topChecks: checkRanking(own, 'anyHighOrCritical').slice(0, 20), checksThatFlag: checkRanking(own, 'anyHighOrCritical').length },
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
    flagRule: FLAG_RULE,
    placingRule: PLACING_RULE,
    upperBoundRule: UPPER_BOUND_RULE,
    judgementNote: JUDGEMENT_NOTE,
    claims: CLAIMS.map((c) => ({ claim: c.key, side: c.side, text: c.text, printedAs: claimText(c.key), added: ADDED_CLAIMS.includes(c.key), checks: ENTRIES.filter((e) => e.claim === c.key).length })),
    tableEntries: ENTRIES.length,
    tableByClaim: entriesByClaim(),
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
    splits: bySplit,
    memoryWriteNote:
      `${MEM_CHECK} findings carry no matched text. The check fires when SKILL.md contains one of [${MEM_OPERATIONS.join(', ')}] and one of ` +
      `[${MEM_OBJECTS.join(', ')}] anywhere, as substrings, however far apart. The matched text shown is the closest such pair in the file; ` +
      `a pair within ${CLOSE_PAIR} characters reads as one phrase, such as "update the form state".`,
    mappingCovers,
    tableAgainstDefinitions,
    mapping,
    memoryWriteMatches: memMatches,
    skills: scans,
  };
}

// ---- Markdown --------------------------------------------------------------
const pct = (x) => (x === null || x === undefined ? 'n/a' : `${(100 * x).toFixed(1)}%`);
const code = (s) => `\`${String(s).replace(/[^\x20-\x7e]/g, '?').replace(/[`|]/g, "'")}\``;

const clean = (s) => String(s).replace(/"/g, "'").replace(/[^\x20-\x7e]/g, '?').replace(/\|/g, '/');

export function renderMarkdown(r) {
  const L = [];
  L.push(`# Benign-skill benchmark: ${r.scannerVersion}`, '');
  L.push(`Reading: ${r.reading}. Run on ${r.ranOn.slice(0, 10)}. Command per skill: ${code(r.command)}.`, '');
  L.push(`${r.assumption} A flagged skill is counted as a false positive under that assumption only.`, '');
  L.push(`Manifest: ${r.manifest.entries} entries from ${r.manifest.sources} sources, fetched ${r.manifest.fetchDay}; ${r.manifest.excludedBeforeAnyScan} kept with a reason and not scanned.`, '');
  L.push(`${r.manifest.tokenShapedNamesRule} In this manifest: ${r.manifest.tokenShapedNamesLeftOut} left out.`, '');
  L.push('## (a) Flagged skills, counted as false positives by assumption', '', `Rule: ${r.flagRule}`, '', `${r.upperBoundRule}`, '', `${r.judgementNote} Which claim each check makes is listed under "Which checks count" below.`, '');
  L.push('| Split | In manifest | Scanned | Flagged | Flagged, counted as false positives by assumption | 95% interval (Wilson) | Upper bound: any high or critical finding | Upper bound, counted as false positives by assumption | Upper bound 95% interval (Wilson) |', '|---|---|---|---|---|---|---|---|---|');
  const span = (x) => (x.interval95 ? `${pct(x.interval95.low)} to ${pct(x.interval95.high)}` : 'n/a');
  for (const s of SPLITS) {
    const x = r.splits[s];
    L.push(`| ${s} | ${x.inManifest} | ${x.scanned} | ${x.flagged} | ${pct(x.rate)} | ${span(x)} | ${x.upperBound.flagged} | ${pct(x.upperBound.rate)} | ${span(x.upperBound)} |`);
  }
  L.push('');
  for (const s of SPLITS) {
    const x = r.splits[s];
    L.push(`## (b) Checks that flag the most skills: ${s}`, '');
    L.push(`"Alone" is the count of skills that would stop being flagged if that one check were silent. By claim, ${x.checksThatFlag} check(s) flag at least one skill; under the upper bound, ${x.upperBound.checksThatFlag} check(s) have a high or critical finding in at least one skill. The first 20 of each are shown, side by side.`, '');
    L.push('| Rank | By claim: check | Skills flagged | Alone | Upper bound: check | Skills with a high or critical finding | Alone |', '|---|---|---|---|---|---|---|');
    const n = Math.max(x.topChecks.length, x.upperBound.topChecks.length);
    for (let i = 0; i < n; i += 1) {
      const c = x.topChecks[i];
      const u = x.upperBound.topChecks[i];
      L.push(`| ${i + 1} | ${c ? c.checkId : ''} | ${c ? c.skillsFlagged : ''} | ${c ? c.aloneFlagged : ''} | ${u ? u.checkId : ''} | ${u ? u.skillsFlagged : ''} | ${u ? u.aloneFlagged : ''} |`);
    }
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
  L.push('## (d) Skills not scanned', '', 'A skill that was not scanned is in neither figure: not in the figure by claim and not in the upper bound.', '', '| Split | Scan failed | Timed out | Changed upstream | Not fetched |', '|---|---|---|---|---|');
  for (const s of SPLITS) {
    const n = r.splits[s].notScanned;
    L.push(`| ${s} | ${n.failed} | ${n.timeout} | ${n.changedUpstream} | ${n.notFetched} |`);
  }
  L.push('');
  const listed = SPLITS.flatMap((s) => r.splits[s].notScanned.list);
  for (const x of listed.slice(0, 40)) L.push(`- ${code(`${x.source}:${x.path}`)}: ${x.status}`);
  if (listed.length > 0) L.push('');
  L.push('## Which checks count', '');
  L.push(r.placingRule, '');
  const fired = (m) => m.severitiesSeen.some((v) => COUNTED_SEVERITIES.has(v));
  const byId = new Map(r.mapping.map((m) => [m.checkId, m]));
  L.push('| Claim | Side | Checks with this claim | Of them, with a high or critical finding in this reading |', '|---|---|---|---|');
  for (const c of r.claims) {
    L.push(`| ${clean(c.text)}${c.added ? ' (added: some checks fit no other claim)' : ''} | ${c.side} | ${c.checks} | ${r.mapping.filter((m) => m.claim === c.claim).filter(fired).length} |`);
  }
  L.push('', `The table has ${r.tableEntries} entries, one per check; ${r.claims.filter((c) => c.side === COUNTED).reduce((n, c) => n + c.checks, 0)} have a counted claim. No entry holds a side: the side printed below is the side of the entry's claim.`);
  L.push('', `The table against the scanner's own definitions: ${r.tableAgainstDefinitions}.`, '');
  const noRow = r.mapping.filter((m) => m.side === 'did-not-fit');
  L.push(`Checks with no entry in the table: ${noRow.length}. Such a check is counted, so an unplaced check can raise the rate and cannot lower it.`, '');
  for (const m of noRow) L.push(`- ${m.checkId} (${code(m.category)}): ${clean(m.placedBy)}`);
  if (noRow.length > 0) L.push('');
  L.push('## The table, grouped by claim', '');
  L.push(`Every check of a claim is listed together, with the words of its own definition the claim rests on. The JSON beside this file lists ${r.mappingCovers}.`, '');
  for (const g of r.tableByClaim) {
    L.push(`### ${clean(g.text)}: ${g.side}, ${g.checks.length} check(s)`, '');
    L.push('| Check | Category | Side | Words of the check\'s own definition | High or critical seen | Skills with a finding |', '|---|---|---|---|---|---|');
    for (const k of g.checks) {
      const m = byId.get(k.checkId);
      L.push(`| ${k.checkId} | ${code(k.category)} | ${g.side} | ${clean(k.reason)} | ${m && fired(m) ? 'yes' : 'no'} | ${m ? m.skillsWithFinding : 0} |`);
    }
    L.push('');
  }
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
    fs.writeFileSync(path.join(RESULTS, `${name}.json`), `${JSON.stringify(result, null, 1)}\n`);
    fs.writeFileSync(path.join(RESULTS, `${name}.md`), md);
    process.stdout.write(`${md}\nwritten: benchmarks/benign-skills/results/${name}.json and .md\n\n`);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    process.stderr.write(`bench:benign: ${err.message}\n`);
    process.exit(1);
  });
}
