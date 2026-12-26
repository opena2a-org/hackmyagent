#!/usr/bin/env node
/**
 * Record the check ids of one release in the list of published check ids.
 *
 * `__tests__/fixtures/published-check-ids.json` holds, for each release from
 * 0.33.2 on, every check id that release carries: the sorted union of the
 * taxonomy keys and the exempt ids, read from the release's own build.
 * `__tests__/hardening/published-check-ids.test.ts` compares that list with
 * the inventory of the tree and with the register of retired ids
 * (`src/hardening/retired-check-ids.ts`), so an id a release carried cannot
 * leave the inventory without a register entry.
 *
 * The change that cuts a release runs this once, after the version in
 * package.json is raised and the tree is built:
 *
 *   npm run build && node scripts/record-check-ids.mjs
 *
 * It reads the version from package.json and the ids from
 * dist/hardening/taxonomy.js, and adds one entry to the list. Until the entry
 * is there, the test above fails on the release's dated CHANGELOG.md heading.
 *
 *   node scripts/record-check-ids.mjs [--from <dir>] [--integrity <value>]
 *                                     [--fixture <file>] [--replace]
 *
 *   --from <dir>         the folder to read: this repository after a build
 *                        (the default), or an unpacked published package
 *   --integrity <value>  the registry's integrity value of the package read,
 *                        kept with the entry (sha512-...)
 *   --fixture <file>     the list to write (the default is the path above)
 *   --replace            write the entry even when the release already has
 *                        one with other ids
 *
 * Nothing is fetched and nothing is sent. Node standard library only.
 *
 * Exit status: 0 when the entry is written or already there unchanged,
 * 1 when the release already has an entry with other ids, 2 on a usage error
 * or a folder that cannot be read.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DEFAULT_FIXTURE = path.join(REPO_ROOT, '__tests__', 'fixtures', 'published-check-ids.json');
const VERSION_RE = /^(\d+)\.(\d+)\.(\d+)$/;
const INTEGRITY_RE = /^sha512-[A-Za-z0-9+/]+={0,2}$/;

const ABOUT =
  'The check ids each published release carries: the sorted union of the taxonomy keys and the exempt ids, ' +
  'read from that release\'s build. scripts/record-check-ids.mjs adds an entry when a release is cut. ' +
  'An entry is not edited afterwards.';

class Usage extends Error {}

function parseArgs(argv) {
  const opts = { from: REPO_ROOT, fixture: DEFAULT_FIXTURE, integrity: undefined, replace: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--replace') {
      opts.replace = true;
    } else if (arg === '--from' || arg === '--fixture' || arg === '--integrity') {
      const value = argv[++i];
      if (value === undefined || value === '') throw new Usage(`${arg} needs a value`);
      opts[arg.slice(2)] = arg === '--integrity' ? value : path.resolve(value);
    } else {
      throw new Usage(`unknown argument: ${arg}`);
    }
  }
  if (opts.integrity !== undefined && !INTEGRITY_RE.test(opts.integrity)) {
    throw new Usage('--integrity takes the registry\'s value, in the form sha512-<base64>');
  }
  return opts;
}

function compareVersions(a, b) {
  const x = VERSION_RE.exec(a).slice(1).map(Number);
  const y = VERSION_RE.exec(b).slice(1).map(Number);
  for (let i = 0; i < 3; i++) {
    if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  }
  return 0;
}

/** The version and the check ids of the build under `dir`. */
function readBuild(dir) {
  const manifestPath = path.join(dir, 'package.json');
  const taxonomyPath = path.join(dir, 'dist', 'hardening', 'taxonomy.js');
  for (const file of [manifestPath, taxonomyPath]) {
    if (!fs.existsSync(file)) throw new Usage(`${file} does not exist (build the tree first, or name another folder with --from)`);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (manifest.name !== 'hackmyagent') throw new Usage(`${manifestPath} is not the hackmyagent package`);
  if (typeof manifest.version !== 'string' || !VERSION_RE.test(manifest.version)) {
    throw new Usage(`${manifestPath}: version ${JSON.stringify(manifest.version)} is not three numbers (X.Y.Z)`);
  }
  const taxonomy = createRequire(import.meta.url)(taxonomyPath);
  const ids = [...new Set([...Object.keys(taxonomy.getTaxonomyMap()), ...taxonomy.TAXONOMY_EXEMPT_CHECKIDS])].sort();
  if (ids.length === 0) throw new Usage(`${taxonomyPath} lists no check id`);
  return { version: manifest.version, ids };
}

function readFixture(file) {
  if (!fs.existsSync(file)) return { about: ABOUT, releases: [] };
  const fixture = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!Array.isArray(fixture.releases)) throw new Usage(`${file} has no "releases" list`);
  return fixture;
}

function main(argv) {
  const opts = parseArgs(argv);
  const { version, ids } = readBuild(opts.from);
  const fixture = readFixture(opts.fixture);
  const shown = path.relative(process.cwd(), opts.fixture) || opts.fixture;

  const entry = { version, ...(opts.integrity ? { npmIntegrity: opts.integrity } : {}), ids };
  const at = fixture.releases.findIndex((r) => r.version === version);
  if (at !== -1) {
    const held = fixture.releases[at];
    const same = JSON.stringify(held.ids) === JSON.stringify(ids);
    if (same && (opts.integrity === undefined || held.npmIntegrity === opts.integrity)) {
      process.stdout.write(`${version}: ${ids.length} ids, already recorded in ${shown}\n`);
      return 0;
    }
    if (!same && !opts.replace) {
      const heldIds = new Set(held.ids);
      const builtIds = new Set(ids);
      process.stderr.write(`${version} already has an entry in ${shown}, and its ids differ from this build's.\n`);
      process.stderr.write(`  only in the entry: ${held.ids.filter((id) => !builtIds.has(id)).join(', ') || 'none'}\n`);
      process.stderr.write(`  only in the build: ${ids.filter((id) => !heldIds.has(id)).join(', ') || 'none'}\n`);
      process.stderr.write('  Pass --replace only when that release is not published yet.\n');
      return 1;
    }
    fixture.releases[at] = entry;
  } else {
    fixture.releases.push(entry);
  }
  fixture.releases.sort((a, b) => compareVersions(a.version, b.version));

  fs.writeFileSync(opts.fixture, `${JSON.stringify({ about: fixture.about ?? ABOUT, releases: fixture.releases }, null, 2)}\n`);
  process.stdout.write(`${version}: ${ids.length} ids recorded in ${shown}\n`);
  return 0;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  if (!(error instanceof Usage)) throw error;
  process.stderr.write(`${error.message}\n`);
  process.exitCode = 2;
}
