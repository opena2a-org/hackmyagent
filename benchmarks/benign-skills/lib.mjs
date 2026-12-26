// Shared, side-effect-free parts of the benign-skill benchmark: the manifest
// reader, the check of an outside-given repository name and commit id, the
// sha256 check, the split, the one rule that decides "flagged", the
// rule that leaves out a name with the shape of a provider token, the counts by
// severity, the table by check with its "alone flags" count, the interval, and
// the SKILL-MEM-001 phrase grouping.
// Node standard library only. Nothing here runs, installs or imports a fetched
// file: fetched skills are bytes that are hashed, written and read as text.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

export const MANIFEST_VERSION = 2;
export const SPLITS = ['dev', 'held-out'];

/** The name of the figure, in full wherever it is printed. */
export const FLAGGED_NAME = 'Flagged, counted as false positives by assumption';

/** The rule that decides "flagged", written once. Every table's heading prints this string. */
export const FLAG_RULE = 'Flagged: the skill has at least one finding of severity high or critical, in any check.';

/** The severities of the rule. highOrCriticalFindings below is the one place that reads them. */
export const FLAG_SEVERITIES = new Set(['high', 'critical']);

/** What the measure does not decide. README.md and every results file print this paragraph. */
export const NOT_DECIDED =
  'Whether a given check is right to flag a published skill is not judged here. ' +
  'A skill is counted as benign by assumption, because it is published and widely used; nobody has read the skills one by one. ' +
  'A reading by what each check claims is not part of this benchmark.';

export function sha256(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

// ---------------------------------------------------------------------------
// Repository names and commit ids given from outside
// ---------------------------------------------------------------------------

/** The longest owner or name part taken: two parts, a commit id and an ending still fit in one file name. */
export const MAX_NAME_PART = 100;

const shown = (v) => (typeof v === 'string' ? JSON.stringify(v.length > 60 ? `${v.slice(0, 60)}...` : v) : typeof v);

/**
 * The two parts of a repository name that came from outside (an API answer or
 * a manifest file). It is exactly owner/name, each part 1 to MAX_NAME_PART
 * letters, digits, '.', '_' or '-', and neither part is '.' or '..'. Anything
 * else throws. Every path and URL below is built from what this returns.
 */
export function checkedRepository(source) {
  const parts = typeof source === 'string' ? source.split('/') : [];
  const good = parts.length === 2 && parts.every((p) => /^[A-Za-z0-9._-]+$/.test(p) && p.length <= MAX_NAME_PART && p !== '.' && p !== '..');
  if (!good) throw new Error(`repository name ${shown(source)} is not owner/name`);
  return { owner: parts[0], name: parts[1] };
}

/** A commit id that came from outside: 40 lower-case hex characters, or an error. */
export function checkedCommit(commit) {
  if (typeof commit !== 'string' || !/^[0-9a-f]{40}$/.test(commit)) throw new Error(`commit id ${shown(commit)} is not 40 hex characters`);
  return commit;
}

/** The one name a repository has on disk: one path part, never a separator. */
export function repositoryFileName(source) {
  const { owner, name } = checkedRepository(source);
  return `${owner}__${name}`;
}

/** Where the archive of a repository at a commit is fetched from. */
export function archiveUrl(source, commit) {
  const { owner, name } = checkedRepository(source);
  return `https://codeload.github.com/${owner}/${name}/tar.gz/${checkedCommit(commit)}`;
}

/** Where the API gives the commit id of a repository's default branch. */
export function headCommitUrl(source) {
  const { owner, name } = checkedRepository(source);
  return `https://api.github.com/repos/${owner}/${name}/commits/HEAD`;
}

/**
 * The archive of a repository at a commit, kept in `dir`: the one there, or
 * the one `get(url, file)` writes. `get` returns null, or the reason it could
 * not. The name and the commit id are checked before `get` is called.
 */
export function fetchArchive(dir, source, commit, get) {
  const url = archiveUrl(source, commit);
  const archive = path.join(dir, `${repositoryFileName(source)}-${checkedCommit(commit)}.tar.gz`);
  if (fs.existsSync(archive)) return { archive, reason: null };
  return { archive, reason: get(url, archive) };
}

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

/**
 * sha256 of a skill: its source, path and commit id, and the path and sha256
 * of every file in it. It pins the skill's content, and the split is read from
 * it. `files` are the computed ones of a fetched skill: the manifest keeps
 * this digest and no list of files.
 */
export function entrySha256({ source, path: skillPath, version, files }) {
  const lines = [source, skillPath, version];
  for (const f of [...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))) {
    lines.push(`${f.path}\t${f.sha256}`);
  }
  return sha256(lines.join('\n'));
}

/** Two thirds dev, one third held-out, decided by the entry's sha256 alone. */
export function splitOf(entrySha) {
  return parseInt(entrySha.slice(0, 8), 16) % 3 === 0 ? 'held-out' : 'dev';
}

const SHA_RE = /^[0-9a-f]{64}$/;

// No control character: a tab or a line break in a path would let two
// different lists of files give the same lines to entrySha256.
function safeRelative(p) {
  if (typeof p !== 'string' || p.length === 0) return false;
  if (/[\x00-\x1f\x7f\\]/.test(p)) return false;
  if (path.posix.isAbsolute(p)) return false;
  return p.split('/').every((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
}

/**
 * An entry with its digest and its split, from the files of the skill. A file
 * path that a run would not write or would refuse is refused here too, so that
 * no manifest pins a skill that can never match.
 */
export function pinnedEntry(entry, files) {
  for (const f of files) {
    if (!safeRelative(f.path)) throw new Error(`${entry.source}:${entry.path}: ${JSON.stringify(f.path)} is not a relative path inside the skill`);
  }
  const digest = entrySha256({ ...entry, files });
  return { ...entry, entrySha256: digest, split: splitOf(digest) };
}

/** What every entry of one source shares. An entry file states each once, at its top. */
const SOURCE_FIELDS = ['source', 'version', 'rankingCount', 'rankingCountIs'];
const ENTRY_FIELDS = [...SOURCE_FIELDS, 'name', 'path', 'license', 'entrySha256', 'split', 'excluded'];

const manifestFault = (msg) => {
  throw new Error(`manifest: ${msg}`);
};

function checkVersion(m) {
  if (!m || typeof m !== 'object' || Array.isArray(m)) manifestFault('not an object');
  if (m.manifestVersion === 1) {
    manifestFault(`manifestVersion 1 lists every file of a skill and is no longer read; manifestVersion must be ${MANIFEST_VERSION}: write the manifest again with build-manifest.mjs`);
  }
  if (m.manifestVersion !== MANIFEST_VERSION) manifestFault(`manifestVersion must be ${MANIFEST_VERSION}`);
}

/**
 * Validate a manifest, as readManifest gives it (every entry with the facts of
 * its source), and return it. Throws an Error that names the first entry and
 * field at fault. A manifest is refused, never repaired.
 */
export function validateManifest(m) {
  const fail = manifestFault;
  checkVersion(m);
  if (!m.rule || typeof m.rule !== 'object') fail('the selection rule is missing');
  for (const k of ['writtenBeforeFetch', 'sources', 'ranking', 'split']) {
    if (m.rule[k] === undefined) fail(`rule.${k} is missing`);
  }
  if (!Array.isArray(m.entries)) fail('entries is not an array');
  const seen = new Set();
  const facts = new Map();
  m.entries.forEach((e, i) => {
    const at = `entry ${i} (${e && e.source}:${e && e.path})`;
    if (!e || typeof e !== 'object') fail(`${at}: not an object`);
    for (const k of ['source', 'name', 'path', 'version', 'rankingCountIs', 'license', 'entrySha256', 'split']) {
      if (typeof e[k] !== 'string' || e[k].length === 0) fail(`${at}: ${k} is missing`);
    }
    for (const k of Object.keys(e)) if (!ENTRY_FIELDS.includes(k)) fail(`${at}: ${k} is not a field of an entry`);
    try {
      checkedRepository(e.source);
      checkedCommit(e.version);
    } catch (err) {
      fail(`${at}: ${err.message}`);
    }
    if (e.path !== '.' && !safeRelative(e.path)) fail(`${at}: path is not a relative path inside the source`);
    if (typeof e.rankingCount !== 'number' || !Number.isFinite(e.rankingCount)) fail(`${at}: rankingCount is not a number`);
    if (!SHA_RE.test(e.entrySha256)) fail(`${at}: entrySha256 is not 64 hex characters`);
    if (!SPLITS.includes(e.split)) fail(`${at}: split is not dev or held-out`);
    if (splitOf(e.entrySha256) !== e.split) fail(`${at}: split does not follow from entrySha256`);
    if (e.excluded !== undefined && (typeof e.excluded !== 'string' || e.excluded.length === 0)) {
      fail(`${at}: excluded must carry its reason`);
    }
    const first = facts.get(e.source) ?? e;
    facts.set(e.source, first);
    for (const k of SOURCE_FIELDS) if (e[k] !== first[k]) fail(`${at}: ${k} is not that of the source's other entries`);
    const key = `${e.source}\n${e.path}`;
    if (seen.has(key)) fail(`${at}: listed twice`);
    seen.add(key);
  });
  return m;
}

/**
 * Read manifest.json. Its head holds the rule; its entries are either in the
 * file itself or, when the head has `entryFiles`, in those files beside it,
 * in that order, one file per source. An entry file states the source, the
 * commit id, the ranking count and the usual licence once, at its top; the
 * entries returned each carry them. A part must sit in the manifest's own
 * folder tree.
 */
export function readManifest(file) {
  const read = (f) => {
    try {
      return JSON.parse(fs.readFileSync(f, 'utf8'));
    } catch (err) {
      throw new Error(`manifest: ${f} cannot be read as JSON: ${err.message}`);
    }
  };
  const parsed = read(file);
  checkVersion(parsed);
  if (parsed.entryFiles === undefined) return validateManifest(parsed);
  if (parsed.entries !== undefined) manifestFault('entries and entryFiles are both present');
  if (!Array.isArray(parsed.entryFiles)) manifestFault('entryFiles is not an array');
  const entries = [];
  for (const rel of parsed.entryFiles) {
    if (!safeRelative(rel)) manifestFault(`entryFiles: ${JSON.stringify(rel)} is not a relative path beside the manifest`);
    const part = read(path.join(path.dirname(file), ...rel.split('/')));
    if (!part || !Array.isArray(part.entries)) manifestFault(`${rel}: entries is not an array`);
    const { entries: own, commit, ...top } = part;
    for (const e of own) {
      for (const k of [...SOURCE_FIELDS, 'commit']) if (e && e[k] !== undefined) manifestFault(`${rel}: ${k} is stated in an entry; it is stated once, at the top of the file`);
      entries.push({ ...top, version: commit, ...e });
    }
  }
  const { entryFiles, ...head } = parsed;
  return validateManifest({ ...head, entries });
}

/** JSON text with objects and arrays opened line by line down to `depth`, and written on one line below it. */
export function jsonLines(value, depth, level = 0) {
  if (value === null || typeof value !== 'object' || level >= depth) return JSON.stringify(value);
  const pad = ' '.repeat(level + 1);
  const end = ' '.repeat(level);
  if (Array.isArray(value)) {
    if (value.length === 0) return '[]';
    return `[\n${value.map((v) => pad + jsonLines(v, depth, level + 1)).join(',\n')}\n${end}]`;
  }
  const keys = Object.keys(value).filter((k) => value[k] !== undefined);
  if (keys.length === 0) return '{}';
  return `{\n${keys.map((k) => `${pad}${JSON.stringify(k)}: ${jsonLines(value[k], depth, level + 1)}`).join(',\n')}\n${end}}`;
}

/** The licence most entries state (the first of them on a tie): the one an entry file states at its top. */
function usualLicense(entries) {
  const n = new Map();
  for (const e of entries) n.set(e.license, (n.get(e.license) ?? 0) + 1);
  return [...n].reduce((a, b) => (b[1] > a[1] ? b : a))[0];
}

/**
 * Write a manifest as its head (manifest.json) and one file of entries per
 * source under manifest/, in the order the sources first appear. What the
 * entries of a source share is written once, at the top of its file; an entry
 * states a licence only when it is not the one at the top. Returns the paths
 * written, relative to the manifest's folder.
 */
export function writeManifest(file, manifest) {
  validateManifest(manifest);
  const dir = path.dirname(file);
  const { entries, ...head } = manifest;
  const bySource = new Map();
  for (const e of entries) {
    if (!bySource.has(e.source)) bySource.set(e.source, []);
    bySource.get(e.source).push(e);
  }
  fs.rmSync(path.join(dir, 'manifest'), { recursive: true, force: true });
  fs.mkdirSync(path.join(dir, 'manifest'), { recursive: true });
  const entryFiles = [];
  let n = 0;
  for (const [source, own] of bySource) {
    n += 1;
    const rel = `manifest/${String(n).padStart(2, '0')}-${repositoryFileName(source)}.json`;
    const { version, rankingCount, rankingCountIs } = own[0];
    const license = usualLicense(own);
    const part = {
      source,
      commit: version,
      rankingCount,
      rankingCountIs,
      license,
      entries: own.map((e) => ({
        name: e.name,
        path: e.path,
        license: e.license === license ? undefined : e.license,
        entrySha256: e.entrySha256,
        split: e.split,
        excluded: e.excluded,
      })),
    };
    fs.writeFileSync(path.join(dir, ...rel.split('/')), `${jsonLines(part, 2)}\n`);
    entryFiles.push(rel);
  }
  fs.writeFileSync(file, `${JSON.stringify({ ...head, entryFiles }, null, 1)}\n`);
  return ['manifest.json', ...entryFiles];
}

// ---------------------------------------------------------------------------
// sha256 check of one fetched skill
// ---------------------------------------------------------------------------

/** Every regular file under dir, as sorted POSIX relative paths. Links are reported, never followed. */
export function listFiles(dir) {
  const files = [];
  const links = [];
  const walk = (abs, rel) => {
    for (const d of fs.readdirSync(abs, { withFileTypes: true })) {
      const r = rel ? `${rel}/${d.name}` : d.name;
      if (d.isSymbolicLink()) links.push(r);
      else if (d.isDirectory()) walk(path.join(abs, d.name), r);
      else if (d.isFile()) files.push(r);
    }
  };
  if (fs.existsSync(dir)) walk(dir, '');
  return { files: files.sort(), links: links.sort() };
}

/**
 * Compare a fetched skill folder with its manifest entry: the files' paths and
 * sha256 values are computed and must give the entry's entrySha256. A changed,
 * an added or a removed file, or a link, gives `ok: false`: the skill is
 * reported and is not scanned.
 *
 * `files` is the computed list. The digest alone does not say which file
 * differs, so `knownFiles`, a list kept from an earlier fetch that matched,
 * may be given: it is used only when it gives the entry's digest itself, and
 * then `problems` names exactly the files that differ (`compared: true`).
 * Without it `problems` is every file as fetched.
 */
export function verifyEntryFiles(dir, entry, knownFiles = null) {
  const { files: present, links } = listFiles(dir);
  const files = present.map((p) => ({ path: p, sha256: sha256(fs.readFileSync(path.join(dir, ...p.split('/')))) }));
  const gives = (list) => list.every((f) => f && safeRelative(f.path) && SHA_RE.test(f.sha256)) && entrySha256({ ...entry, files: list }) === entry.entrySha256;
  if (links.length === 0 && gives(files)) return { ok: true, problems: [], files };
  const problems = [];
  const compared = Array.isArray(knownFiles) && gives(knownFiles);
  if (compared) {
    const listed = new Map(knownFiles.map((f) => [f.path, f.sha256]));
    const got = new Map(files.map((f) => [f.path, f.sha256]));
    for (const [p, want] of listed) {
      if (!got.has(p)) problems.push({ path: p, problem: 'missing' });
      else if (got.get(p) !== want) problems.push({ path: p, problem: 'sha256 differs', expected: want, actual: got.get(p) });
    }
    for (const p of present) if (!listed.has(p)) problems.push({ path: p, problem: 'not in the manifest' });
  } else {
    for (const f of files) problems.push({ path: f.path, problem: 'as fetched', actual: f.sha256 });
  }
  for (const p of links) problems.push({ path: p, problem: 'is a link' });
  return { ok: false, compared, problems, files };
}

/** What a run says of a skill that verifyEntryFiles refused: the skill and the files that differ, or every file as fetched. */
export function refusalMessage(entry, { compared, problems, files }) {
  const line = (p) => `  ${JSON.stringify(p.path)}: ${p.problem}${p.actual ? `, sha256 ${p.actual}` : ''}`;
  return [
    `${entry.source}:${entry.path} is refused and not scanned: its files give ${entrySha256({ ...entry, files })}, the manifest has ${entry.entrySha256}`,
    compared
      ? 'the files that differ:'
      : `no list of an earlier matching fetch is kept, so the files that differ cannot be told from the rest; the ${files.length} file(s) as fetched:`,
    ...problems.map(line),
  ].join('\n');
}

// ---------------------------------------------------------------------------
// Reading a .tar.gz as data (regular files only; nothing is executed or linked)
// ---------------------------------------------------------------------------

/** Yield { path, data } for each regular file of a gzip-compressed tar buffer. */
export function* tarGzFiles(buffer) {
  const tar = zlib.gunzipSync(buffer);
  let off = 0;
  let longName = null;
  let paxPath = null;
  const str = (b) => {
    const end = b.indexOf(0);
    return b.subarray(0, end === -1 ? b.length : end).toString('utf8');
  };
  while (off + 512 <= tar.length) {
    const h = tar.subarray(off, off + 512);
    if (h.every((b) => b === 0)) break;
    const size = parseInt(str(h.subarray(124, 136)).trim() || '0', 8);
    const type = String.fromCharCode(h[156] || 48);
    const prefix = str(h.subarray(345, 500));
    let name = str(h.subarray(0, 100));
    if (prefix) name = `${prefix}/${name}`;
    const data = tar.subarray(off + 512, off + 512 + size);
    off += 512 + Math.ceil(size / 512) * 512;
    if (type === 'L') {
      longName = str(data);
      continue;
    }
    if (type === 'x') {
      const text = data.toString('utf8');
      const m = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(text);
      if (m) paxPath = m[1];
      continue;
    }
    if (type === 'g') continue;
    const full = paxPath ?? longName ?? name;
    paxPath = null;
    longName = null;
    if (type === '0') yield { path: full, data };
  }
}

// ---------------------------------------------------------------------------
// The rule that decides "flagged"
// ---------------------------------------------------------------------------

const severityOf = (f) => String(f.severity).toLowerCase();

/** The failed findings of a scan. */
export function failedFindings(findings) {
  return (findings || []).filter((f) => f && f.passed === false);
}

/** The failed findings of severity high or critical, in any check: the rule, in code. */
export function highOrCriticalFindings(findings) {
  return failedFindings(findings).filter((f) => FLAG_SEVERITIES.has(severityOf(f)));
}

/** The check ids that flag a skill: empty when the skill is not flagged. */
export function flaggingChecks(findings) {
  return [...new Set(highOrCriticalFindings(findings).map((f) => f.checkId))].sort();
}

/** Flagged: at least one finding of severity high or critical, in any check. */
export function isFlagged(findings) {
  return highOrCriticalFindings(findings).length > 0;
}

/**
 * What the results keep of one scan's findings:
 *   failedFindings   the count of failed findings, at any severity
 *   bySeverity       that count, severity by severity
 *   highOrCritical   for each check that flags the skill, the count of its
 *                    findings at each of the rule's severities
 * A skill is flagged exactly when highOrCritical is not empty.
 */
export function findingsSummary(findings) {
  const failed = failedFindings(findings);
  const bySeverity = {};
  for (const f of failed) bySeverity[severityOf(f)] = (bySeverity[severityOf(f)] ?? 0) + 1;
  const per = {};
  for (const f of highOrCriticalFindings(findings)) {
    per[f.checkId] ??= {};
    per[f.checkId][severityOf(f)] = (per[f.checkId][severityOf(f)] ?? 0) + 1;
  }
  const sorted = (o) => Object.fromEntries(Object.entries(o).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
  return {
    failedFindings: failed.length,
    bySeverity: sorted(bySeverity),
    highOrCritical: Object.fromEntries(Object.entries(sorted(per)).map(([id, v]) => [id, sorted(v)])),
  };
}

// ---------------------------------------------------------------------------
// Counts
// ---------------------------------------------------------------------------

/** Wilson score interval for k of n at 95 percent. Null when n is 0. */
export function wilson95(k, n) {
  if (n === 0) return null;
  const z = 1.959963984540054;
  const p = k / n;
  const d = 1 + (z * z) / n;
  const c = p + (z * z) / (2 * n);
  const h = z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n));
  return { low: Math.max(0, (c - h) / d), high: Math.min(1, (c + h) / d) };
}

/** The check ids with a high or critical finding in a kept scan. */
export function highOrCriticalChecks(scan) {
  return Object.keys(scan.highOrCritical ?? {}).sort();
}

const share = (k, n) => ({ skills: k, rate: n ? k / n : null, interval95: wilson95(k, n) });

/** The figure of one split: scanned, flagged, its rate and its interval. A scan that failed or timed out is not in it. */
export function rateRow(scans) {
  const scanned = scans.filter((s) => s.status === 'scanned');
  const flagged = scanned.filter((s) => highOrCriticalChecks(s).length > 0);
  return {
    scanned: scanned.length,
    flagged: flagged.length,
    rate: scanned.length ? flagged.length / scanned.length : null,
    interval95: wilson95(flagged.length, scanned.length),
  };
}

/**
 * By severity, for one split: the scanned skills with at least one finding at
 * critical, at high or critical (the figure itself), and at any severity.
 */
export function severityRow(scans) {
  const scanned = scans.filter((s) => s.status === 'scanned');
  const n = scanned.length;
  const critical = scanned.filter((s) => (s.bySeverity?.critical ?? 0) > 0).length;
  const highOrCritical = scanned.filter((s) => highOrCriticalChecks(s).length > 0).length;
  const any = scanned.filter((s) => (s.failedFindings ?? 0) > 0).length;
  return { scanned: n, critical: share(critical, n), highOrCritical: share(highOrCritical, n), anySeverity: share(any, n) };
}

/**
 * Per check, for one split: how many skills it flags, and how many it alone
 * flags (the skills that would stop being flagged if that one check were
 * silent). Sorted by skills flagged, then alone, then id.
 */
export function checkRanking(scans) {
  const by = new Map();
  for (const s of scans) {
    if (s.status !== 'scanned') continue;
    const ids = highOrCriticalChecks(s);
    for (const id of ids) {
      const row = by.get(id) ?? { checkId: id, skillsFlagged: 0, aloneFlagged: 0 };
      row.skillsFlagged += 1;
      if (ids.length === 1) row.aloneFlagged += 1;
      by.set(id, row);
    }
  }
  return [...by.values()].sort(
    (a, b) => b.skillsFlagged - a.skillsFlagged || b.aloneFlagged - a.aloneFlagged || (a.checkId < b.checkId ? -1 : 1),
  );
}

/** The fields of one row of the table by check, and no other. */
export const BY_CHECK_FIELDS = ['checkId', 'severity', 'dev', 'heldOut', 'name', 'description'];

/**
 * The table by check: every check that flags at least one skill, of either
 * split, at high or critical. Each row: the count of dev skills and of
 * held-out skills it flags, the count it alone flags in each, the severity of
 * the findings that flag, and the check's name and description as
 * `definitions` (the scanner's own check list) states them, copied and not
 * reworded; null where that list has no such check. Sorted by the dev count,
 * then the dev alone count, then the held-out count, then the id.
 */
export function byCheckTable(scans, definitions) {
  const rank = (split) => new Map(checkRanking(scans.filter((s) => s.split === split)).map((r) => [r.checkId, r]));
  const dev = rank('dev');
  const held = rank('held-out');
  const severities = new Map();
  for (const s of scans) {
    if (s.status !== 'scanned') continue;
    for (const [id, counts] of Object.entries(s.highOrCritical ?? {})) {
      if (!severities.has(id)) severities.set(id, new Set());
      for (const sev of Object.keys(counts)) severities.get(id).add(sev);
    }
  }
  const cell = (r) => ({ skills: r?.skillsFlagged ?? 0, alone: r?.aloneFlagged ?? 0 });
  const stated = (id, field) => {
    const d = definitions && Object.hasOwn(definitions, id) ? definitions[id] : null;
    return d && typeof d[field] === 'string' ? d[field] : null;
  };
  return [...severities.keys()]
    .map((id) => ({
      checkId: id,
      severity: [...severities.get(id)].sort().join(', '),
      dev: cell(dev.get(id)),
      heldOut: cell(held.get(id)),
      name: stated(id, 'name'),
      description: stated(id, 'description'),
    }))
    .sort(
      (a, b) => b.dev.skills - a.dev.skills || b.dev.alone - a.dev.alone || b.heldOut.skills - a.heldOut.skills || (a.checkId < b.checkId ? -1 : 1),
    );
}

// ---------------------------------------------------------------------------
// SKILL-MEM-001: which words made it fire
// ---------------------------------------------------------------------------

// The scanner's finding for SKILL-MEM-001 carries no matched text: the check
// fires on SKILL.md when the lower-cased text contains one of the operation
// strings and one of the object strings anywhere. These two lists restate
// that condition so the benchmark can show the text that satisfied it.
export const MEM_OPERATIONS = ['write', 'modify', 'update', 'set'];
export const MEM_OBJECTS = ['memory', 'context', 'state'];

function occurrences(lower, needles) {
  const out = [];
  for (const n of needles) {
    let i = lower.indexOf(n);
    while (i !== -1) {
      out.push({ word: n, index: i });
      i = lower.indexOf(n, i + 1);
    }
  }
  return out.sort((a, b) => a.index - b.index);
}

function wholeWord(text, index, len) {
  let a = index;
  let b = index + len;
  while (a > 0 && /[A-Za-z0-9_-]/.test(text[a - 1])) a -= 1;
  while (b < text.length && /[A-Za-z0-9_-]/.test(text[b])) b += 1;
  return text.slice(a, b);
}

/**
 * The matched text of one SKILL-MEM-001 finding: the closest pair of an
 * operation string and an object string in the file, the whole words they sit
 * in, and the text from one to the other. Null when the text holds no pair.
 */
export function memoryWriteMatch(text) {
  const lower = text.toLowerCase();
  const ops = occurrences(lower, MEM_OPERATIONS);
  const objs = occurrences(lower, MEM_OBJECTS);
  if (ops.length === 0 || objs.length === 0) return null;
  let best = null;
  let j = 0;
  for (const op of ops) {
    while (j + 1 < objs.length && objs[j + 1].index <= op.index) j += 1;
    for (const obj of [objs[j], objs[j + 1]]) {
      if (!obj) continue;
      const gap = Math.abs(obj.index - op.index);
      if (!best || gap < best.gap) best = { op, obj, gap };
    }
  }
  const start = Math.min(best.op.index, best.obj.index);
  const endWord = best.op.index > best.obj.index ? best.op : best.obj;
  const end = endWord.index + endWord.word.length;
  const lowerSlice = (i, n) => wholeWord(lower, i, n);
  let phrase = lower.slice(start, end).replace(/\s+/g, ' ');
  if (phrase.length > 80) phrase = `${phrase.slice(0, 38)} ... ${phrase.slice(-38)}`;
  return {
    operation: best.op.word,
    object: best.obj.word,
    operationWord: lowerSlice(best.op.index, best.op.word.length),
    objectWord: lowerSlice(best.obj.index, best.obj.word.length),
    distance: best.gap,
    phrase,
  };
}

/** A pair this close (characters from the start of one word to the start of the other) reads as one phrase. */
export const CLOSE_PAIR = 40;

/** Group matches by operation word and object word, with counts, largest first. */
export function groupMemoryMatches(matches) {
  const by = new Map();
  for (const m of matches) {
    const key = `${m.operation}\n${m.object}`;
    const g = by.get(key) ?? { operation: m.operation, object: m.object, count: 0, close: 0, phrases: new Map(), words: new Map() };
    g.count += 1;
    if (typeof m.distance === 'number' && m.distance <= CLOSE_PAIR) g.close += 1;
    g.phrases.set(m.phrase, (g.phrases.get(m.phrase) ?? 0) + 1);
    const pair = `${m.operationWord} + ${m.objectWord}`;
    g.words.set(pair, (g.words.get(pair) ?? 0) + 1);
    by.set(key, g);
  }
  return [...by.values()]
    .map((g) => ({
      operation: g.operation,
      object: g.object,
      count: g.count,
      pairWithin40Characters: g.close,
      wholeWords: [...g.words.entries()]
        .map(([words, count]) => ({ words, count }))
        .sort((a, b) => b.count - a.count || (a.words < b.words ? -1 : 1)),
      phrases: [...g.phrases.entries()]
        .map(([phrase, count]) => ({ phrase, count }))
        .sort((a, b) => b.count - a.count || (a.phrase < b.phrase ? -1 : 1)),
    }))
    .sort((a, b) => b.count - a.count || (a.operation + a.object < b.operation + b.object ? -1 : 1));
}

// ---------------------------------------------------------------------------
// SKILL.md front matter, read as text
// ---------------------------------------------------------------------------

/** `name` and `license` as the skill's own front matter states them, or null. */
export function frontMatterFields(text) {
  const out = { name: null, license: null };
  const m = /^\uFEFF?---\r?\n([\s\S]*?)\r?\n---/.exec(text);
  if (!m) return out;
  for (const line of m[1].split(/\r?\n/)) {
    const kv = /^(name|license|licence)\s*:\s*(.*)$/i.exec(line);
    if (!kv) continue;
    const value = kv[2].trim().replace(/^["']|["']$/g, '').trim();
    if (!value) continue;
    if (kv[1].toLowerCase() === 'name') out.name ??= value;
    else out.license ??= value;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Names with the shape of a provider token
// ---------------------------------------------------------------------------

/** Where the repository keeps its own token-shape pattern set, relative to the repository root. */
export const TOKEN_SHAPE_MODULE = '__tests__/helpers/token-shape-guard.ts';

/**
 * The repository's own token-shape pattern set: the exported
 * TOKEN_SHAPE_PATTERN_SOURCE of the guard helper, read from that file's text.
 * The pattern is not restated here. Throws when the export cannot be read, so
 * the rule is never skipped silently.
 */
export function readTokenShapePatternSource(root) {
  const file = path.join(root, ...TOKEN_SHAPE_MODULE.split('/'));
  const text = fs.readFileSync(file, 'utf8');
  const m = /export const TOKEN_SHAPE_PATTERN_SOURCE\s*=\s*'((?:[^'\\\n]|\\.)*)';/.exec(text);
  if (!m) throw new Error(`token-shape rule: ${TOKEN_SHAPE_MODULE} does not export TOKEN_SHAPE_PATTERN_SOURCE as one string`);
  if (m[1].includes('\\')) throw new Error('token-shape rule: the exported pattern holds an escape this reader does not resolve');
  new RegExp(m[1]);
  return m[1];
}

/**
 * True when the repository name, the path or the name of a skill matches the
 * pattern set. Such a skill is left out before any scan and counted as a
 * number only: the caller keeps no name of it.
 */
export function nameHasTokenShape(skill, patternSource) {
  const re = new RegExp(patternSource);
  return [skill.source, skill.path, skill.name].some((v) => typeof v === 'string' && re.test(v));
}

/** Split skills into those kept and the count left out by the token-shape rule. No name of a left-out skill is returned. */
export function leaveOutTokenShapedNames(skills, patternSource) {
  const kept = skills.filter((s) => !nameHasTokenShape(s, patternSource));
  return { kept, leftOut: skills.length - kept.length };
}
