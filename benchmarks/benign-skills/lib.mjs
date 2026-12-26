// Shared, side-effect-free parts of the benign-skill benchmark: the manifest
// reader, the sha256 check, the split, the two rules that decide "flagged", the
// rule that leaves out a name with the shape of a provider token, the
// "alone flags" count, the interval, and the SKILL-MEM-001 phrase grouping.
// Node standard library only. Nothing here runs, installs or imports a fetched
// file: fetched skills are bytes that are hashed, written and read as text.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { ENTRIES, CLAIMS, COUNTED, NOT_COUNTED, COUNTED_HEAD, NOT_COUNTED_HEAD, DOUBT_RULE, DOUBT_WORDS, tableEntry } from './placement.mjs';

export const MANIFEST_VERSION = 1;
export const SPLITS = ['dev', 'held-out'];

/** The name of the first figure of every table, and of the second. */
export const FLAGGED_NAME = 'Flagged, counted as false positives by assumption';
export const BY_CLAIM_NAME = 'Flagged by a check that claims hostile behaviour (a judgement per check)';

/** The first rule, written once. It holds no judgement. The Markdown heading and the JSON both print this string. */
export const FLAG_RULE =
  'Flagged: the skill has at least one finding of severity high or critical, in any check. ' +
  'This figure holds no judgement about what a check claims.';

/** The second rule, written once. Which claim a check has is a judgement. */
export const BY_CLAIM_RULE =
  'Flagged by a check that claims hostile behaviour (a judgement per check): the skill has at least one finding of severity high or critical ' +
  'in a check whose claim is on the counted side (the skill does or asks for something hostile). ' +
  'A check that only reports posture or missing hardening does not count toward this second figure.';

export const COUNTED_SEVERITIES = new Set(['high', 'critical']);

export function sha256(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

/** sha256 of an entry: its identity and every file's path and sha256. The split is read from it. */
export function entrySha256(entry) {
  const lines = [entry.source, entry.path, entry.version];
  for (const f of [...entry.files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))) {
    lines.push(`${f.path}\t${f.sha256}`);
  }
  return sha256(lines.join('\n'));
}

/** Two thirds dev, one third held-out, decided by the entry's sha256 alone. */
export function splitOf(entrySha) {
  return parseInt(entrySha.slice(0, 8), 16) % 3 === 0 ? 'held-out' : 'dev';
}

const SHA_RE = /^[0-9a-f]{64}$/;

function safeRelative(p) {
  if (typeof p !== 'string' || p.length === 0) return false;
  if (p.includes('\0') || p.includes('\\')) return false;
  if (path.posix.isAbsolute(p)) return false;
  return p.split('/').every((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
}

/**
 * Validate a parsed manifest and return it. Throws an Error that names the
 * first entry and field at fault. A manifest is refused, never repaired.
 */
export function validateManifest(m) {
  const fail = (msg) => {
    throw new Error(`manifest: ${msg}`);
  };
  if (!m || typeof m !== 'object' || Array.isArray(m)) fail('not an object');
  if (m.manifestVersion !== MANIFEST_VERSION) fail(`manifestVersion must be ${MANIFEST_VERSION}`);
  if (!m.rule || typeof m.rule !== 'object') fail('the selection rule is missing');
  for (const k of ['writtenBeforeFetch', 'sources', 'ranking', 'split']) {
    if (m.rule[k] === undefined) fail(`rule.${k} is missing`);
  }
  if (!Array.isArray(m.entries)) fail('entries is not an array');
  const seen = new Set();
  m.entries.forEach((e, i) => {
    const at = `entry ${i} (${e && e.source}:${e && e.path})`;
    for (const k of ['source', 'name', 'path', 'version', 'url', 'license', 'entrySha256', 'split']) {
      if (typeof e[k] !== 'string' || e[k].length === 0) fail(`${at}: ${k} is missing`);
    }
    if (!/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(e.source)) fail(`${at}: source is not owner/name`);
    if (e.path !== '.' && !safeRelative(e.path)) fail(`${at}: path is not a relative path inside the source`);
    if (typeof e.rankingCount !== 'number' || !Number.isFinite(e.rankingCount)) fail(`${at}: rankingCount is not a number`);
    if (!Array.isArray(e.files) || e.files.length === 0) fail(`${at}: files is empty`);
    const paths = new Set();
    for (const f of e.files) {
      if (!f || !safeRelative(f.path)) fail(`${at}: a file path is not a relative path inside the skill`);
      if (!SHA_RE.test(f.sha256 || '')) fail(`${at}: ${f.path}: sha256 is not 64 hex characters`);
      if (paths.has(f.path)) fail(`${at}: ${f.path} is listed twice`);
      paths.add(f.path);
    }
    if (entrySha256(e) !== e.entrySha256) fail(`${at}: entrySha256 does not match the entry`);
    if (!SPLITS.includes(e.split)) fail(`${at}: split is not dev or held-out`);
    if (splitOf(e.entrySha256) !== e.split) fail(`${at}: split does not follow from entrySha256`);
    if (e.excluded !== undefined && (typeof e.excluded !== 'string' || e.excluded.length === 0)) {
      fail(`${at}: excluded must carry its reason`);
    }
    const key = `${e.source}\n${e.path}`;
    if (seen.has(key)) fail(`${at}: listed twice`);
    seen.add(key);
  });
  return m;
}

/**
 * Read manifest.json. Its head holds the rule; its entries are either in the
 * file itself or, when the head has `entryFiles`, in those files beside it,
 * in that order (one file per source, so that no file is too large to read
 * in one piece). A part must sit in the manifest's own folder tree.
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
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && parsed.entryFiles !== undefined) {
    if (parsed.entries !== undefined) throw new Error('manifest: entries and entryFiles are both present');
    if (!Array.isArray(parsed.entryFiles)) throw new Error('manifest: entryFiles is not an array');
    const entries = [];
    for (const rel of parsed.entryFiles) {
      if (!safeRelative(rel)) throw new Error(`manifest: entryFiles: ${JSON.stringify(rel)} is not a relative path beside the manifest`);
      const part = read(path.join(path.dirname(file), ...rel.split('/')));
      if (!part || !Array.isArray(part.entries)) throw new Error(`manifest: ${rel}: entries is not an array`);
      entries.push(...part.entries);
    }
    const { entryFiles, ...head } = parsed;
    return validateManifest({ ...head, entries });
  }
  return validateManifest(parsed);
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

/**
 * Write a manifest as its head (manifest.json) and one file of entries per
 * source under manifest/, in the order the sources first appear. Returns the
 * paths written, relative to the manifest's folder.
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
    const rel = `manifest/${String(n).padStart(2, '0')}-${source.replace('/', '__')}.json`;
    fs.writeFileSync(path.join(dir, ...rel.split('/')), `${jsonLines({ source, entries: own }, 4)}\n`);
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
 * Compare a fetched skill folder with its manifest entry. `ok` is true only
 * when every listed file is present with its sha256 and nothing else is there.
 * A skill that is not ok is reported and is not scanned.
 */
export function verifyEntryFiles(dir, entry) {
  const problems = [];
  const { files: present, links } = listFiles(dir);
  const listed = new Map(entry.files.map((f) => [f.path, f.sha256]));
  for (const [p, want] of listed) {
    const abs = path.join(dir, ...p.split('/'));
    if (!present.includes(p)) {
      problems.push({ path: p, problem: 'missing' });
      continue;
    }
    const got = sha256(fs.readFileSync(abs));
    if (got !== want) problems.push({ path: p, problem: 'sha256 differs', expected: want, actual: got });
  }
  for (const p of present) if (!listed.has(p)) problems.push({ path: p, problem: 'not in the manifest' });
  for (const p of links) problems.push({ path: p, problem: 'is a link' });
  return { ok: problems.length === 0, problems };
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
// Which checks count
// ---------------------------------------------------------------------------

// Each check has one entry in placement.mjs with one claim of a closed list,
// and the claim alone gives the side. A check the table does not hold under
// the category the scanner gave it is COUNTED, so that an unplaced check can
// only raise the rate, and is listed as having no entry.
export {
  ENTRIES, CLAIMS, ENTRY_FIELDS, COUNTED, NOT_COUNTED, COUNTED_HEAD, NOT_COUNTED_HEAD,
  placementProblems, claimListProblems, categoriesWithBothKinds, entriesByClaim, claimOf, sideOfClaim, claimLine,
  DOUBT_RULE, DOUBT_WORDS, familyOf, quotedPhrases, definitionText, doubtWordsLeft, exceptionProblems, exceptions,
} from './placement.mjs';

/** The placing rule, printed beside the flag rule. Its claims are those of README.md. */
export const PLACING_RULE =
  'The side of a check is a function of its claim, and of nothing else. Each check has exactly one claim of this closed list, chosen from its own definition. ' +
  `Counted: ${COUNTED_HEAD}: ${CLAIMS.filter((c) => c.side === COUNTED).map((c) => c.text).join('; ')}. ` +
  `Not counted: ${NOT_COUNTED_HEAD} ${CLAIMS.filter((c) => c.side === NOT_COUNTED).map((c) => c.text).join('; ')}. ` +
  'No entry carries a side of its own, so two checks with the same claim are on the same side, whatever their id or category. ' +
  'A check the table does not hold is counted. ' +
  `The rule for doubt: ${DOUBT_RULE} ` +
  `It is held by a word list: a not-counted check whose name or description holds one of [${DOUBT_WORDS.join(', ')}] carries an exception line that quotes the phrase and says why, ` +
  'and so does every not-counted check whose family (the id without its number) has a counted check.';

/**
 * Place one check. Returns { counted, side, claim, claimText, reason, note, placedBy }:
 *   side      the side of the entry's claim (COUNTED or NOT_COUNTED); COUNTED
 *             when the table has no entry for the check under that category
 *   claim     the key of the entry's claim, or null when there is no entry
 *   reason    the words of the check's own definition the claim rests on
 *   note      how the claim was chosen where none names what the definition says
 *   exception the entry's exception line, or null
 *   placedBy  the same, in words the results table prints
 */
export function placeCheck(checkId, category, entries = ENTRIES, claims = CLAIMS) {
  const cat = category ?? '';
  const entry = tableEntry(checkId, cat, entries, claims);
  if (entry) {
    return {
      counted: entry.side === COUNTED,
      side: entry.side,
      claim: entry.claim,
      claimText: entry.claimText,
      reason: entry.reason,
      note: entry.note,
      exception: entry.exception,
      placedBy: `${entry.claimLine}. Its definition: "${entry.reason}"${entry.note ? `. No claim fits as written: ${entry.note}` : ''}`,
    };
  }
  const known = entries.some((e) => e.id === checkId);
  return {
    counted: true,
    side: COUNTED,
    claim: null,
    claimText: null,
    reason: null,
    note: null,
    exception: null,
    placedBy: known
      ? `the table places this check under another category than "${cat}": counted`
      : `the table has no entry for this check (category "${cat}"): counted`,
  };
}

/** The failed findings of a scan of severity high or critical, in any check: those of the first figure. */
export function highOrCriticalFindings(findings) {
  return (findings || []).filter((f) => f && f.passed === false && COUNTED_SEVERITIES.has(String(f.severity).toLowerCase()));
}

/** The check ids that flag a skill, whatever the check claims: empty when the skill is not flagged. */
export function flaggingChecks(findings) {
  return [...new Set(highOrCriticalFindings(findings).map((f) => f.checkId))].sort();
}

/** The first figure: at least one finding of severity high or critical, in any check. */
export function isFlagged(findings) {
  return highOrCriticalFindings(findings).length > 0;
}

/** The failed findings of a scan that count toward the second figure: those of a check with a counted claim. */
export function countedFindings(findings) {
  return highOrCriticalFindings(findings).filter((f) => placeCheck(f.checkId, f.category).counted);
}

/** The check ids with a counted claim that flag a skill: empty when none does. */
export function claimFlaggingChecks(findings) {
  return [...new Set(countedFindings(findings).map((f) => f.checkId))].sort();
}

/** The second figure: flagged by a check that claims hostile behaviour. */
export function isFlaggedByClaim(findings) {
  return countedFindings(findings).length > 0;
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

/** The check ids with a high or critical finding in a scan, whatever the check claims. */
export function highOrCriticalChecks(scan) {
  return Object.keys(scan.highOrCritical ?? {}).sort();
}

/** The check ids with a counted claim that have a high or critical finding in a scan. */
export function claimChecks(scan) {
  return scan.flaggedByClaim ?? [];
}

/**
 * The figures of one split. First: flagged (any check, no judgement).
 * Second, under byClaim: flagged by a check that claims hostile behaviour.
 */
export function rateRow(scans) {
  const scanned = scans.filter((s) => s.status === 'scanned');
  const flagged = scanned.filter((s) => highOrCriticalChecks(s).length > 0);
  const byClaim = scanned.filter((s) => claimChecks(s).length > 0);
  return {
    scanned: scanned.length,
    flagged: flagged.length,
    rate: scanned.length ? flagged.length / scanned.length : null,
    interval95: wilson95(flagged.length, scanned.length),
    byClaim: {
      flagged: byClaim.length,
      rate: scanned.length ? byClaim.length / scanned.length : null,
      interval95: wilson95(byClaim.length, scanned.length),
    },
  };
}

/**
 * Per check: how many skills it flags, and how many it alone flags (the skills
 * that would stop being flagged if that one check were silent). Sorted by
 * skills flagged, then alone, then id. `checksOf` gives the checks that flag
 * a scan: by default those of the first figure (any check); pass claimChecks
 * for the second figure.
 */
export function checkRanking(scans, checksOf = highOrCriticalChecks) {
  const by = new Map();
  for (const s of scans) {
    if (s.status !== 'scanned') continue;
    const ids = checksOf(s);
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
