#!/usr/bin/env node
/**
 * Vendors the check-to-technique mapping of the agent threat matrix and
 * writes `src/hardening/technique-map.ts` from it.
 *
 * The published package ships `dist` only, so the scanner cannot read a JSON
 * file beside its source at run time. The mapping is therefore kept in two
 * forms: the upstream files, byte for byte, under
 * `vendor/agent-threat-matrix/`, and a TypeScript module generated from them
 * that the build compiles into `dist`. A scan reads the module and nothing
 * else: no file, no network.
 *
 * `vendor/agent-threat-matrix/pin.json` names the upstream repository, the
 * commit the files were read at, the sha256 and size of each file, and
 * `pending`: check ids created here after the pinned commit, which the
 * upstream mapping does not list yet. An id leaves `pending` when a later pin
 * lists it.
 *
 * Usage:
 *
 *   node scripts/vendor-technique-map.mjs            write the module from the vendored files
 *   node scripts/vendor-technique-map.mjs --check    exit 1 when the module on disk is not what
 *                                                    the vendored files produce
 *   node scripts/vendor-technique-map.mjs --fetch    download the files at the pinned commit,
 *                                                    refuse bytes whose sha256 is not the pinned
 *                                                    one, then write the module
 *   node scripts/vendor-technique-map.mjs --fetch --commit <40-hex sha>
 *                                                    move the pin to another commit of main:
 *                                                    download, record the new sha256 values in
 *                                                    pin.json, then write the module
 *
 * Only `--fetch` uses the network. A download that fails stops the run and
 * leaves every file as it was: a technique id is never derived from another
 * source.
 */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const VENDOR_DIR = join(ROOT, 'vendor', 'agent-threat-matrix');
const PIN_PATH = join(VENDOR_DIR, 'pin.json');
const MODULE_PATH = join(ROOT, 'src', 'hardening', 'technique-map.ts');

const MAPPING_FILE = 'mappings/hackmyagent-checks.json';
const IDS_FILE = 'technique-ids.json';
const VENDORED_FILES = [MAPPING_FILE, IDS_FILE];

const COMMIT = /^[0-9a-f]{40}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const REPOSITORY = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const CHECK_ID = /^[A-Z0-9]+(?:-[A-Z0-9]+)*$/;
const TECHNIQUE_ID = /^T-[0-9]{4}(?:\.[0-9]{3})?$/;
const VERSION = /^[0-9]+\.[0-9]+(?:\.[0-9]+)?$/;
const STATUSES = ['mapped', 'unassessed', 'no-technique'];

function fail(message) {
  process.stderr.write(`vendor-technique-map: ${message}\n`);
  process.exit(1);
}

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function byCodePoint(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function readPin() {
  const pin = JSON.parse(readFileSync(PIN_PATH, 'utf8'));
  if (typeof pin.repository !== 'string' || !REPOSITORY.test(pin.repository)) fail('pin.json: repository is not owner/name');
  if (typeof pin.commit !== 'string' || !COMMIT.test(pin.commit)) fail('pin.json: commit is not a 40-character sha');
  for (const file of VENDORED_FILES) {
    const entry = pin.files?.[file];
    if (!entry || typeof entry.sha256 !== 'string' || !SHA256.test(entry.sha256)) fail(`pin.json: no sha256 for ${file}`);
    if (!Number.isInteger(entry.bytes) || entry.bytes <= 0) fail(`pin.json: no size for ${file}`);
  }
  if (!Array.isArray(pin.pending) || pin.pending.some((id) => typeof id !== 'string' || !CHECK_ID.test(id))) {
    fail('pin.json: pending is not a list of check ids');
  }
  return pin;
}

/** The vendored bytes of one file, refused when they are not the pinned ones. */
function readVendored(pin, file) {
  const bytes = readFileSync(join(VENDOR_DIR, file));
  const entry = pin.files[file];
  if (bytes.length !== entry.bytes) fail(`${file}: ${bytes.length} bytes on disk, pin.json records ${entry.bytes}`);
  const digest = sha256(bytes);
  if (digest !== entry.sha256) fail(`${file}: sha256 ${digest} on disk, pin.json records ${entry.sha256}`);
  return bytes;
}

/**
 * Read the two vendored files into the values the module carries. Every id
 * and status is checked against a fixed shape before it is written into
 * source text, and an entry with a key this script does not know stops the
 * run, so a later upstream format is read on purpose and not by accident.
 */
function readSource(pin) {
  const idsDoc = JSON.parse(readVendored(pin, IDS_FILE).toString('utf8'));
  if (typeof idsDoc.version !== 'string' || !VERSION.test(idsDoc.version)) fail(`${IDS_FILE}: version is not a version number`);
  if (!Array.isArray(idsDoc.ids) || idsDoc.ids.length === 0) fail(`${IDS_FILE}: ids is not a list`);
  for (const id of idsDoc.ids) {
    if (typeof id !== 'string' || !TECHNIQUE_ID.test(id)) fail(`${IDS_FILE}: ${JSON.stringify(id)} is not a technique id`);
  }
  const techniqueIds = [...idsDoc.ids].sort(byCodePoint);
  if (new Set(techniqueIds).size !== techniqueIds.length) fail(`${IDS_FILE}: an id is listed twice`);
  const known = new Set(techniqueIds);

  const mapDoc = JSON.parse(readVendored(pin, MAPPING_FILE).toString('utf8'));
  if (mapDoc.schemaVersion !== 1) fail(`${MAPPING_FILE}: schemaVersion ${JSON.stringify(mapDoc.schemaVersion)} is not 1`);
  if (!mapDoc.checks || typeof mapDoc.checks !== 'object' || Array.isArray(mapDoc.checks)) fail(`${MAPPING_FILE}: checks is not an object`);

  const mapped = [];
  const unassessed = [];
  const noTechnique = [];
  for (const checkId of Object.keys(mapDoc.checks).sort(byCodePoint)) {
    if (!CHECK_ID.test(checkId)) fail(`${MAPPING_FILE}: ${JSON.stringify(checkId)} is not a check id`);
    const entry = mapDoc.checks[checkId];
    if (!entry || typeof entry !== 'object' || !STATUSES.includes(entry.status)) fail(`${MAPPING_FILE}: ${checkId} has no known status`);
    const allowed = entry.status === 'mapped' ? ['status', 'techniqueId'] : entry.status === 'no-technique' ? ['status', 'reason'] : ['status'];
    const unknown = Object.keys(entry).filter((key) => !allowed.includes(key));
    if (unknown.length > 0) fail(`${MAPPING_FILE}: ${checkId} (${entry.status}) carries ${unknown.join(', ')}, which this script does not read`);
    if (entry.status === 'mapped') {
      if (typeof entry.techniqueId !== 'string' || !TECHNIQUE_ID.test(entry.techniqueId)) fail(`${MAPPING_FILE}: ${checkId} is mapped without a technique id`);
      if (!known.has(entry.techniqueId)) fail(`${MAPPING_FILE}: ${checkId} names ${entry.techniqueId}, which ${IDS_FILE} does not list`);
      // The primary id first. The pinned file carries a primary id only; the
      // value is a list so that related ids can follow it.
      mapped.push([checkId, [entry.techniqueId]]);
    } else if (entry.status === 'unassessed') {
      unassessed.push(checkId);
    } else {
      noTechnique.push(checkId);
    }
  }

  const pending = [...pin.pending].sort(byCodePoint);
  if (new Set(pending).size !== pending.length) fail('pin.json: a pending id is listed twice');
  for (const id of pending) {
    if (Object.prototype.hasOwnProperty.call(mapDoc.checks, id)) fail(`pin.json: ${id} is pending, and the vendored mapping already lists it`);
  }

  return { matrixVersion: idsDoc.version, techniqueIds, mapped, unassessed, noTechnique, pending };
}

/** A text table as source: a template literal with one row per line. */
function textTable(name, rows) {
  return `const ${name} = \`\n${rows.join('\n')}\n\`;`;
}

function renderModule(pin) {
  const src = readSource(pin);
  return `/**
 * GENERATED FILE. Do not edit by hand.
 *
 * Written by \`node scripts/vendor-technique-map.mjs\` from the files under
 * \`vendor/agent-threat-matrix/\`, which are copies of the agent threat
 * matrix's own files at the commit \`vendor/agent-threat-matrix/pin.json\`
 * names. To change a value here, change the pin and run the script.
 *
 * What it holds: for each check id, the matrix technique ids the upstream
 * mapping gives it, the primary id first. A check the mapping lists as not
 * assessed yet, or as having no technique, has an empty list, and so has a
 * check id created after the pinned commit (\`PENDING_CHECK_IDS\`). Nothing
 * here is read from a scanned tree or fetched during a scan.
 *
 * The ids are written as rows of text, one per line, and not as quoted
 * literals. The check id census of this repository reads a quoted check id
 * in \`src\` as a place where a finding is emitted, and this module emits
 * none: it would count every id below as emitted here.
 */

/** Where the mapping was read from, and the sha256 of the bytes read. */
export const TECHNIQUE_MAP_SOURCE = {
  repository: '${pin.repository}',
  commit: '${pin.commit}',
  matrixVersion: '${src.matrixVersion}',
  mappingPath: '${MAPPING_FILE}',
  mappingSha256: '${pin.files[MAPPING_FILE].sha256}',
  techniqueIdsPath: '${IDS_FILE}',
  techniqueIdsSha256: '${pin.files[IDS_FILE].sha256}',
} as const;

/** Every technique id of the matrix at the pinned commit, one per row. */
${textTable('TECHNIQUE_ID_ROWS', src.techniqueIds)}

/** Checks the mapping gives a technique: check id, primary id, then related ids. */
${textTable('MAPPED_ROWS', src.mapped.map(([checkId, ids]) => `${checkId} ${ids.join(' ')}`))}

/** Check ids the mapping lists and has not assessed yet. */
${textTable('UNASSESSED_ROWS', src.unassessed)}

/** Check ids the mapping lists as having no technique. */
${textTable('NO_TECHNIQUE_ROWS', src.noTechnique)}

/** Check ids created after the pinned commit, which the mapping does not list yet. */
${textTable('PENDING_ROWS', src.pending)}

function rows(table: string): string[] {
  return table.split('\\n').filter((row) => row.length > 0);
}

/** Every technique id of the matrix at the pinned commit. */
export const TECHNIQUE_IDS: readonly string[] = rows(TECHNIQUE_ID_ROWS);

/** Check ids the mapping gives a technique: [check id, [primary id, related ids...]]. */
export const MAPPED_CHECKS: ReadonlyArray<readonly [string, readonly string[]]> = rows(MAPPED_ROWS).map((row) => {
  const [checkId, ...techniqueIds] = row.split(' ');
  return [checkId, techniqueIds] as const;
});

/** Check ids the mapping lists and has not assessed yet. */
export const UNASSESSED_CHECK_IDS: readonly string[] = rows(UNASSESSED_ROWS);

/** Check ids the mapping lists as having no technique. */
export const NO_TECHNIQUE_CHECK_IDS: readonly string[] = rows(NO_TECHNIQUE_ROWS);

/** Check ids created after the pinned commit, which the mapping does not list yet. */
export const PENDING_CHECK_IDS: readonly string[] = rows(PENDING_ROWS);

const TECHNIQUES_BY_CHECK: ReadonlyMap<string, readonly string[]> = new Map(MAPPED_CHECKS);

const LISTED_CHECK_IDS: ReadonlySet<string> = new Set([
  ...MAPPED_CHECKS.map(([checkId]) => checkId),
  ...UNASSESSED_CHECK_IDS,
  ...NO_TECHNIQUE_CHECK_IDS,
]);

/**
 * The technique ids of a check: the primary id first, then related ids. An
 * empty list for a check with no technique in the mapping. The list is a new
 * array on each call.
 */
export function getTechniqueIds(checkId: string): string[] {
  return [...(TECHNIQUES_BY_CHECK.get(checkId) ?? [])];
}

/** True when the vendored mapping lists the check id, whatever its status. */
export function isListedInTechniqueMap(checkId: string): boolean {
  return LISTED_CHECK_IDS.has(checkId);
}

/** The \`techniqueMap\` object of a JSON report: which mapping the technique ids came from. */
export interface TechniqueMapInfo {
  matrixVersion: string;
  repository: string;
  commit: string;
  mappingPath: string;
  mappingSha256: string;
}

export function techniqueMapInfo(): TechniqueMapInfo {
  return {
    matrixVersion: TECHNIQUE_MAP_SOURCE.matrixVersion,
    repository: TECHNIQUE_MAP_SOURCE.repository,
    commit: TECHNIQUE_MAP_SOURCE.commit,
    mappingPath: TECHNIQUE_MAP_SOURCE.mappingPath,
    mappingSha256: TECHNIQUE_MAP_SOURCE.mappingSha256,
  };
}
`;
}

async function download(repository, commit, file) {
  const url = `https://raw.githubusercontent.com/${repository}/${commit}/${file}`;
  let response;
  try {
    response = await fetch(url, { redirect: 'error' });
  } catch (error) {
    fail(`could not fetch ${url}: ${error instanceof Error ? error.message : String(error)}. Nothing was changed.`);
  }
  if (!response.ok) fail(`could not fetch ${url}: HTTP ${response.status}. Nothing was changed.`);
  return Buffer.from(await response.arrayBuffer());
}

async function fetchVendored(pin, newCommit) {
  const commit = newCommit ?? pin.commit;
  // Every file is downloaded and checked before the first one is written.
  const fetched = [];
  for (const file of VENDORED_FILES) {
    const bytes = await download(pin.repository, commit, file);
    if (newCommit === undefined) {
      const digest = sha256(bytes);
      if (digest !== pin.files[file].sha256) fail(`${file} at ${commit}: sha256 ${digest}, pin.json records ${pin.files[file].sha256}. Nothing was changed.`);
    }
    fetched.push([file, bytes]);
  }
  for (const [file, bytes] of fetched) {
    writeFileSync(join(VENDOR_DIR, file), bytes);
    pin.files[file] = { sha256: sha256(bytes), bytes: bytes.length };
  }
  if (newCommit !== undefined) {
    pin.commit = newCommit;
    writeFileSync(PIN_PATH, JSON.stringify(pin, null, 2) + '\n');
  }
}

async function main() {
  const args = process.argv.slice(2);
  const known = ['--check', '--fetch', '--commit'];
  const commitAt = args.indexOf('--commit');
  const commitArg = commitAt === -1 ? undefined : args[commitAt + 1];
  const stray = args.filter((arg, i) => !known.includes(arg) && !(commitAt !== -1 && i === commitAt + 1));
  if (stray.length > 0) fail(`unknown argument ${stray[0]}`);
  if (commitAt !== -1 && !args.includes('--fetch')) fail('--commit is read only with --fetch');
  if (commitAt !== -1 && (commitArg === undefined || !COMMIT.test(commitArg))) fail('--commit takes a 40-character commit sha');
  if (args.includes('--check') && args.includes('--fetch')) fail('--check and --fetch are separate runs');

  const pin = readPin();
  if (args.includes('--fetch')) await fetchVendored(pin, commitArg);

  const rendered = renderModule(pin);
  if (args.includes('--check')) {
    let onDisk = '';
    try {
      onDisk = readFileSync(MODULE_PATH, 'utf8');
    } catch {
      // An absent module is a stale one.
    }
    if (onDisk !== rendered) fail('src/hardening/technique-map.ts is not what the vendored files produce; run node scripts/vendor-technique-map.mjs');
    process.stdout.write('src/hardening/technique-map.ts matches the vendored files\n');
    return;
  }
  writeFileSync(MODULE_PATH, rendered);
  process.stdout.write('wrote src/hardening/technique-map.ts\n');
}

await main();
