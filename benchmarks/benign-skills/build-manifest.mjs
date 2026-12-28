#!/usr/bin/env node
// Writes benchmarks/benign-skills/manifest.json (the head) and one file of
// entries per source under benchmarks/benign-skills/manifest/. Run once; the benchmark itself
// (run.mjs) only reads the manifest. The sources and the rule below were
// written before anything was fetched, and are copied into the manifest's head.
//
//   node benchmarks/benign-skills/build-manifest.mjs
//
// Fetched files are other people's: they are hashed and read as text. Nothing
// fetched is executed, installed or imported. One request at a time, a pause
// between requests, no sign-in and no key.

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  sha256, pinnedEntry, tarGzFiles, frontMatterFields, validateManifest, writeManifest, MANIFEST_VERSION,
  checkedRepository, checkedCommit, headCommitUrl, fetchArchive,
  readTokenShapePatternSource, nameHasTokenShape,
} from './lib.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CACHE = path.join(HERE, '..', '..', '.cache', 'benign-skills');
const TARBALLS = path.join(CACHE, 'tarballs');

// ---- The rule, written before the fetch -----------------------------------
export const RULE = {
  writtenBeforeFetch: true,
  sources:
    'Public registries and public repositories of agent skills. Registries first asked for: ClawHub (clawhub.ai), ' +
    'skills.sh and Smithery (smithery.ai). Repositories: the public GitHub repositories that carry the topic ' +
    '"claude-skills" or the topic "agent-skills", as the GitHub repository search API lists them. ' +
    'Each repository is one source. A source that cannot be reached without a key or a sign-in is named under ' +
    'fetch.notFetched and contributes nothing.',
  ranking:
    'Most used first, by the count the host itself gives on the day of the fetch: for a GitHub repository, its star ' +
    'count from the search API (ties by full name). Repositories are walked from the most starred down. A repository ' +
    'is taken when its default branch holds at least one SKILL.md. A skill is a folder that holds a SKILL.md and is ' +
    'not inside another such folder; all its regular files belong to it. Inside a repository skills are taken in path ' +
    'order, at most 60 from one repository, so that no source is over half of the total. The walk stops at the first ' +
    'repository after which at least 300 skills from at least 3 sources are in.',
  leftOutAndCounted:
    'Repositories owned by this organisation (opena2a-org) are left out and counted. Kept in the manifest with a ' +
    'reason, and not scanned: a skill whose files are byte for byte those of an earlier entry, and a skill of more ' +
    'than 200 files or more than 10 MB. A repository whose archive is over 200 MB or cannot be fetched is named ' +
    'under fetch.candidates with the reason. All of this is decided before any scan; no entry is dropped or swapped ' +
    'after its scan result was seen.',
  tokenShapedNames:
    'A fetched skill whose repository name, path or name matches the repository\'s own token-shape pattern set ' +
    '(TOKEN_SHAPE_PATTERN_SOURCE of __tests__/helpers/token-shape-guard.ts) is left out before any scan and counted ' +
    'as a number only, under counts.tokenShapedNamesLeftOut. No name of such a skill is kept, here or anywhere.',
  split:
    'Written once: an entry is "held-out" when the first 8 hex digits of its entrySha256, read as a number, are ' +
    'divisible by 3, and "dev" otherwise (two thirds dev, one third held-out). entrySha256 is the sha256 of the ' +
    'source, the path, the commit id and each file path with its sha256.',
  assumption:
    'These skills are assumed benign because they are published and widely used. No one has read them one by one.',
};
const TOPICS = ['claude-skills', 'agent-skills'];
const OWN_ORGANISATION = 'opena2a-org';
// Read from the repository's own guard helper, never restated here.
const TOKEN_SHAPE = readTokenShapePatternSource(path.resolve(HERE, '..', '..'));
const PER_SOURCE = 60;
const TARGET = 300;
const MIN_SOURCES = 3;
const MAX_ARCHIVE = 200 * 1024 * 1024;
const MAX_SKILL_FILES = 200;
const MAX_SKILL_BYTES = 10 * 1024 * 1024;
const PAUSE_MS = 2000;
const REGISTRIES = ['https://clawhub.ai/', 'https://skills.sh/', 'https://smithery.ai/'];

const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

/** One request, then a pause. Returns { ok, body?, reason? }. */
function get(url, { out, maxBytes, accept } = {}) {
  const args = ['-sSL', '--fail', '--connect-timeout', '15', '--max-time', '300', '-A', 'benign-skills-benchmark'];
  if (accept) args.push('-H', `Accept: ${accept}`);
  if (maxBytes) args.push('--max-filesize', String(maxBytes));
  if (out) args.push('-o', out);
  args.push(url);
  try {
    const body = execFileSync('curl', args, { maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });
    return { ok: true, body };
  } catch (err) {
    if (out) fs.rmSync(out, { force: true });
    return { ok: false, reason: `curl exit ${err.status}: ${String(err.stderr || '').trim().split('\n').pop()}` };
  } finally {
    sleep(PAUSE_MS);
  }
}

/**
 * The repositories of one answer of the search API. Their names come from
 * outside: a name that is not owner/name stops the build here, before it is
 * used for anything.
 */
export function searchedRepositories(text, topic) {
  return JSON.parse(text).items.map((repo) => {
    checkedRepository(repo.full_name);
    return { fullName: repo.full_name, stars: repo.stargazers_count, topic };
  });
}

function skillsOf(archive) {
  const files = [];
  for (const f of tarGzFiles(fs.readFileSync(archive))) {
    const rel = f.path.split('/').slice(1).join('/'); // drop the archive's top folder
    if (rel) files.push({ path: rel, data: f.data });
  }
  const dirs = files
    .filter((f) => path.posix.basename(f.path) === 'SKILL.md')
    .map((f) => path.posix.dirname(f.path))
    .sort();
  const outer = dirs.filter((d) => !dirs.some((o) => o !== d && (o === '.' || d.startsWith(`${o}/`))));
  return outer.map((dir) => {
    const inside = files.filter((f) => dir === '.' || f.path.startsWith(`${dir}/`));
    const own = inside
      .map((f) => ({ path: dir === '.' ? f.path : f.path.slice(dir.length + 1), data: f.data }))
      .sort((a, b) => (a.path < b.path ? -1 : 1));
    return { dir, files: own };
  });
}

function licenceOf(skill) {
  const md = skill.files.find((f) => f.path === 'SKILL.md');
  const stated = frontMatterFields(md.data.toString('utf8')).license;
  if (stated) return stated;
  const file = skill.files.find((f) => /^(LICEN[SC]E|COPYING)(\.[A-Za-z]+)?$/i.test(f.path));
  if (file) {
    const first = file.data.toString('utf8').split(/\r?\n/).map((l) => l.trim()).find((l) => l.length > 0) ?? '';
    return `${file.path}: ${first.slice(0, 80)}`;
  }
  return 'none stated';
}

function main() {
  fs.mkdirSync(TARBALLS, { recursive: true });
  const fetchDay = new Date().toISOString().slice(0, 10);
  const notFetched = [];

  for (const url of REGISTRIES) {
    const r = get(url);
    if (!r.ok) notFetched.push({ source: url, reason: `registry not reachable from this run without a key: ${r.reason}` });
    else notFetched.push({ source: url, reason: 'reachable, but no keyless documented listing API was used in this fetch' });
  }

  const found = new Map();
  for (const topic of TOPICS) {
    const url = `https://api.github.com/search/repositories?q=topic:${topic}&sort=stars&order=desc&per_page=50`;
    const r = get(url, { accept: 'application/vnd.github+json' });
    if (!r.ok) throw new Error(`search for topic ${topic} failed: ${r.reason}`);
    for (const repo of searchedRepositories(r.body.toString('utf8'), topic)) found.set(repo.fullName, repo);
  }
  const ranked = [...found.values()].sort((a, b) => b.stars - a.stars || (a.fullName < b.fullName ? -1 : 1));

  const entries = [];
  const candidates = [];
  const byContent = new Map();
  let ownOrganisation = 0;
  let tokenShapedNames = 0; // a number only: no name of a left-out skill is kept
  const included = () => entries.filter((e) => !e.excluded);
  const sources = () => new Set(included().map((e) => e.source));

  for (const repo of ranked) {
    if (included().length >= TARGET && sources().size >= MIN_SOURCES) break;
    if (nameHasTokenShape({ source: repo.fullName }, TOKEN_SHAPE)) {
      tokenShapedNames += 1;
      continue;
    }
    const note = { source: repo.fullName, stars: repo.stars };
    candidates.push(note);
    if (repo.fullName.toLowerCase().startsWith(`${OWN_ORGANISATION}/`)) {
      ownOrganisation += 1;
      note.outcome = 'left out: published by this organisation';
      continue;
    }
    const head = get(headCommitUrl(repo.fullName), { accept: 'application/vnd.github.sha' });
    let commit;
    try {
      commit = checkedCommit(head.ok ? head.body.toString('utf8').trim() : '');
    } catch {
      note.outcome = `not fetched: no commit id (${head.reason ?? 'unexpected answer'})`;
      continue;
    }
    const { archive, reason } = fetchArchive(TARBALLS, repo.fullName, commit, (url, out) => get(url, { out, maxBytes: MAX_ARCHIVE }).reason ?? null);
    if (reason) {
      note.outcome = `not fetched: ${reason}`;
      continue;
    }
    let skills;
    try {
      skills = skillsOf(archive);
    } catch (err) {
      note.outcome = `not read: ${err.message}`;
      continue;
    }
    if (skills.length === 0) {
      note.outcome = 'not taken: no SKILL.md on the default branch';
      continue;
    }
    let taken = 0;
    for (const skill of skills) {
      if (taken >= PER_SOURCE) break;
      const md = skill.files.find((f) => f.path === 'SKILL.md');
      const bytes = skill.files.reduce((n, f) => n + f.data.length, 0);
      const over = skill.files.length > MAX_SKILL_FILES || bytes > MAX_SKILL_BYTES;
      const listed = over ? [md] : skill.files;
      const unpinned = {
        source: repo.fullName,
        name: frontMatterFields(md.data.toString('utf8')).name ?? path.posix.basename(skill.dir === '.' ? repo.fullName : skill.dir),
        path: skill.dir,
        version: commit,
        license: licenceOf(skill),
        rankingCount: repo.stars,
        rankingCountIs: 'GitHub stars of the repository on the day of the fetch',
      };
      if (nameHasTokenShape(unpinned, TOKEN_SHAPE)) {
        tokenShapedNames += 1;
        continue;
      }
      const entry = pinnedEntry(unpinned, listed.map((f) => ({ path: f.path, sha256: sha256(f.data) })));
      const content = sha256(skill.files.map((f) => `${f.path}\t${sha256(f.data)}`).join('\n'));
      if (over) {
        entry.excluded = `over the size cap (${skill.files.length} files, ${bytes} bytes): only SKILL.md is in its sha256`;
      } else if (byContent.has(content)) {
        entry.excluded = `same files as ${byContent.get(content)}`;
      } else {
        byContent.set(content, `${entry.source}:${entry.path}`);
        taken += 1;
      }
      entries.push(entry);
    }
    delete note.stars; // stated once, with the commit id, at the top of the source's entry file
    note.skillsFound = skills.length;
    note.outcome = `taken: ${taken} skill(s)`;
    console.log(`${repo.fullName} (${repo.stars} stars): ${skills.length} found, ${taken} taken; total ${included().length}`);
  }

  const perSource = {};
  for (const e of included()) perSource[e.source] = (perSource[e.source] ?? 0) + 1;
  const manifest = {
    manifestVersion: MANIFEST_VERSION,
    rule: RULE,
    fetch: {
      day: fetchDay,
      searchQueries: TOPICS.map((t) => `topic:${t} sort:stars`),
      notFetched,
      candidates,
    },
    counts: {
      entries: entries.length,
      included: included().length,
      excluded: entries.length - included().length,
      sources: Object.keys(perSource).length,
      perSource,
      largestSourceShare: Math.max(...Object.values(perSource)) / included().length,
      dev: included().filter((e) => e.split === 'dev').length,
      heldOut: included().filter((e) => e.split === 'held-out').length,
      ownOrganisationLeftOut: ownOrganisation,
      tokenShapedNamesLeftOut: tokenShapedNames,
    },
    entries,
  };
  validateManifest(manifest);
  writeManifest(path.join(HERE, 'manifest.json'), manifest);
  console.log(JSON.stringify(manifest.counts, null, 1));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
