/**
 * Maps the scanner's checks to the sections of an outside page.
 *
 * Each source is a directory under `mappings/`, named by its source id:
 *
 *   mappings/<source id>/snapshot.json   the page's headings at one pinned
 *                                        commit: title, level, anchor and
 *                                        path, never the page's text
 *   mappings/<source id>/mapping.json    for each section, the checks that
 *                                        relate to it. The `derived` block of
 *                                        the file is written by this script
 *   docs/<source id>.md                  the mapping as a page, written by
 *                                        this script
 *
 * Usage:
 *
 *   npx tsx scripts/section-mapping.ts             write the derived blocks and the pages
 *   npx tsx scripts/section-mapping.ts --check     exit 1 when a mapping is refused, or when a
 *                                                  file on disk is not what this script writes
 *   npx tsx scripts/section-mapping.ts --compare   read each page again and report the sections
 *                                                  added, removed or renamed since the snapshot;
 *                                                  exit 1 when there are any
 *   npx tsx scripts/section-mapping.ts --snapshot [--commit <40-hex sha>]
 *                                                  read the page's headings again, at that commit
 *                                                  or at the last one that changed the page
 *
 * A run that could not be done, such as a page that could not be read, exits 2.
 *
 *   --source <id>    only that source
 *   --root <dir>     read and write `mappings/` and `docs/` under another directory
 *
 * Only `--compare` and `--snapshot` use the network. The page is read as text;
 * nothing in it is run. To add a source, write its `snapshot.json` with the
 * `source` block, run `--snapshot`, then write its `mapping.json`.
 */
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { CHECK_DEFINITIONS } from '../src/hardening/check-definitions';
import { getAttackClass, getCountedCheckIds, getNotCountedCheckIds } from '../src/hardening/taxonomy';
import { REMOVED_CHECKS } from '../src/explain-registry';

const REPO_ROOT = path.resolve(__dirname, '..');

/** The relations a check can have to a section, strongest first. */
export const RELATIONS = {
  covers: 'a finding shows that the main thing the section asks for is not done.',
  'covers in part': 'a finding shows that one thing the section asks for is not done.',
  related: 'the check detects a condition close to the section. A finding does not by itself show that something the section asks for is not done.',
} as const;
export type Relation = keyof typeof RELATIONS;
const COVERING: ReadonlySet<string> = new Set<Relation>(['covers', 'covers in part']);

export interface Heading {
  id: string;
  level: number;
  title: string;
  anchor: string;
}

export interface Snapshot {
  schemaVersion: 1;
  source: {
    id: string;
    title: string;
    page: string;
    repository: string;
    branch: string;
    path: string;
    /** The directory name in `path` that is the page's version, when it has one. */
    version?: string;
    commit: string;
    committedAt: string;
    readAt: string;
    pageSha256: string;
  };
  headingsSha256: string;
  headings: Heading[];
}

export interface MappedCheck {
  id: string;
  relation: Relation;
  why: string;
  /** The file of this repository whose code or test shows the behaviour. */
  shownBy: string;
}

export interface Derived {
  counts: Record<string, number>;
  sectionsNoCheckCovers: Array<{ id: string; title: string; relatedChecks: string[] }>;
  subjectChecksInNoSection: Array<{ id: string; name: string }>;
}

export interface Mapping {
  schemaVersion: 1;
  source: string;
  /** `headingsSha256` of the snapshot this mapping was written against. */
  headingsSha256: string;
  /** What makes a check a check of this subject: a term its definition names. */
  subject: { label: string; terms: string[] };
  /** Headings at this level or above are each mapped or listed in `asksNothing`. */
  sectionLevel: number;
  sections: Array<{ id: string; title: string; checks: MappedCheck[] }>;
  asksNothing: Array<{ id: string; reason: string }>;
  derived?: Derived;
}

const sha256 = (text: string | Buffer): string => createHash('sha256').update(text).digest('hex');

/** The anchor of a heading: lower case, punctuation dropped, spaces as hyphens. */
export function anchorOf(title: string): string {
  return title.toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, '').trim().replace(/\s+/g, '-');
}

/**
 * The headings of a Markdown or MDX page. Front matter and fenced code are
 * skipped. An id is the path of anchors down to the heading, so that two
 * headings with one title under different sections have different ids.
 */
export function readHeadings(page: string): Heading[] {
  const headings: Heading[] = [];
  const parents: Heading[] = [];
  const used = new Set<string>();
  const lines = page.split(/\r?\n/);
  let start = 0;
  if (lines[0] === '---') {
    const end = lines.indexOf('---', 1);
    if (end !== -1) start = end + 1;
  }
  let fence: string | undefined;
  for (const line of lines.slice(start)) {
    const mark = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(line);
    if (mark) {
      if (fence === undefined) fence = mark[1];
      else if (mark[1][0] === fence[0] && mark[1].length >= fence.length && mark[2].trim() === '') fence = undefined;
      continue;
    }
    if (fence !== undefined) continue;
    const match = /^ {0,3}(#{1,6})\s+(.+?)(?:\s+#+)?\s*$/.exec(line);
    if (!match) continue;
    const level = match[1].length;
    const title = match[2].replace(/\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/[`*]/g, '');
    const anchor = anchorOf(title);
    while (parents.length > 0 && parents[parents.length - 1].level >= level) parents.pop();
    const base = [...parents.slice(-1).map((p) => p.id), anchor].join('/');
    let id = base;
    for (let n = 2; used.has(id); n++) id = `${base}-${n}`;
    used.add(id);
    const heading = { id, level, title, anchor };
    headings.push(heading);
    parents.push(heading);
  }
  return headings;
}

export function headingsSha256(headings: readonly Heading[]): string {
  return sha256(headings.map((h) => `${h.level}\t${h.id}\t${h.title}\t${h.anchor}\n`).join(''));
}

export interface HeadingChanges {
  added: string[];
  removed: string[];
  renamed: Array<{ from: string; to: string }>;
}

/**
 * What changed between two lists of headings. Children are compared under
 * matching parents. A heading that left and one that came at the same place
 * between unchanged neighbours is a rename, and its own children are compared
 * as the same section's.
 */
export function compareHeadings(before: readonly Heading[], after: readonly Heading[]): HeadingChanges {
  const changes: HeadingChanges = { added: [], removed: [], renamed: [] };
  const childrenOf = (all: readonly Heading[], parent: string): Heading[] =>
    all.filter((h) => h.id.slice(0, Math.max(0, h.id.lastIndexOf('/'))) === parent);
  const local = (h: Heading): string => h.id.slice(h.id.lastIndexOf('/') + 1);
  const under = (all: readonly Heading[], h: Heading): string[] =>
    all.filter((x) => x.id === h.id || x.id.startsWith(`${h.id}/`)).map((x) => x.id);

  const walk = (oldParent: string, newParent: string): void => {
    const olds = childrenOf(before, oldParent);
    const news = childrenOf(after, newParent);
    const newNames = new Set(news.map(local));
    const oldNames = new Set(olds.map(local));
    /** Unmatched headings, grouped by the unchanged neighbour they follow. */
    const group = (list: Heading[], kept: Set<string>): Map<string, Heading[]> => {
      const groups = new Map<string, Heading[]>();
      let last = '';
      for (const h of list) {
        if (kept.has(local(h))) last = local(h);
        else groups.set(last, [...(groups.get(last) ?? []), h]);
      }
      return groups;
    };
    const gone = group(olds, newNames);
    const come = group(news, oldNames);
    for (const h of olds) {
      const match = news.find((n) => local(n) === local(h));
      if (!match) continue;
      if (match.title !== h.title) changes.renamed.push({ from: `${h.id} ("${h.title}")`, to: `${match.id} ("${match.title}")` });
      walk(h.id, match.id);
    }
    for (const [after_, left] of gone) {
      const arrived = come.get(after_) ?? [];
      left.forEach((h, i) => {
        const to = arrived[i];
        if (to && to.level === h.level) {
          changes.renamed.push({ from: h.id, to: to.id });
          walk(h.id, to.id);
        } else {
          changes.removed.push(...under(before, h));
          if (to) changes.added.push(...under(after, to));
        }
      });
      for (const h of arrived.slice(left.length)) changes.added.push(...under(after, h));
      come.delete(after_);
    }
    for (const list of come.values()) for (const h of list) changes.added.push(...under(after, h));
  };
  walk('', '');
  return changes;
}

/** Every reason a check id cannot be mapped, or undefined when it can. */
function refusedCheck(id: string, counted: ReadonlySet<string>): string | undefined {
  if (Object.prototype.hasOwnProperty.call(REMOVED_CHECKS, id)) {
    return `check ${id} is retired; ${REMOVED_CHECKS[id]} is the check that remains`;
  }
  if (counted.has(id)) return undefined;
  if (getNotCountedCheckIds().some((family) => family.ids.includes(id))) return `check ${id} is not one a scan reports`;
  return `check ${id} does not exist`;
}

/** Every reason the snapshot or the mapping is refused. An empty list means both hold. */
export function problemsOf(snapshot: Snapshot, mapping: Mapping, sourceId = snapshot.source.id): string[] {
  const problems: string[] = [];
  const counted = new Set(getCountedCheckIds());
  const byId = new Map(snapshot.headings.map((h) => [h.id, h]));

  if (snapshot.schemaVersion !== 1 || mapping.schemaVersion !== 1) problems.push('schemaVersion is not 1');
  if (snapshot.source.id !== sourceId) problems.push(`the snapshot's source id is ${snapshot.source.id}, not ${sourceId}`);
  if (mapping.source !== sourceId) problems.push(`the mapping's source id is ${mapping.source}, not ${sourceId}`);
  const digest = headingsSha256(snapshot.headings);
  if (digest !== snapshot.headingsSha256) {
    problems.push(`the snapshot's headings hash to ${digest}, and it records ${snapshot.headingsSha256}`);
  }
  if (mapping.headingsSha256 !== snapshot.headingsSha256) {
    problems.push(`the mapping was written against headings ${mapping.headingsSha256}, and the snapshot records ${snapshot.headingsSha256}`);
  }

  const accounted = new Set<string>();
  const account = (id: string): void => {
    if (!byId.has(id)) problems.push(`section ${id} is not in the snapshot`);
    if (accounted.has(id)) problems.push(`section ${id} is listed twice`);
    accounted.add(id);
  };
  for (const section of mapping.sections) {
    account(section.id);
    const heading = byId.get(section.id);
    if (heading && heading.title !== section.title) {
      problems.push(`section ${section.id} is titled "${heading.title}" in the snapshot, not "${section.title}"`);
    }
    const seen = new Set<string>();
    for (const check of section.checks) {
      const at = `section ${section.id}`;
      const refused = refusedCheck(check.id, counted);
      if (refused) problems.push(`${at}: ${refused}`);
      if (seen.has(check.id)) problems.push(`${at}: check ${check.id} is listed twice`);
      seen.add(check.id);
      if (!Object.prototype.hasOwnProperty.call(RELATIONS, check.relation)) {
        problems.push(`${at}: check ${check.id} has the relation "${check.relation}", which is not one of ${Object.keys(RELATIONS).join(', ')}`);
      }
      if (!/^\S[^\n|]*\.$/.test(check.why ?? '')) problems.push(`${at}: check ${check.id} has no sentence saying why`);
      let shown = '';
      try {
        shown = fs.readFileSync(path.join(REPO_ROOT, check.shownBy), 'utf8');
      } catch {
        // Reported below: a file that cannot be read shows nothing.
      }
      if (!shown.includes(check.id)) problems.push(`${at}: ${check.shownBy} does not name check ${check.id}`);
    }
  }
  for (const entry of mapping.asksNothing) {
    account(entry.id);
    if (!entry.reason) problems.push(`section ${entry.id} asks nothing, with no reason given`);
  }
  for (const heading of snapshot.headings) {
    if (heading.level <= mapping.sectionLevel && !accounted.has(heading.id)) {
      problems.push(`section ${heading.id} is in the snapshot and not in the mapping`);
    }
  }
  return problems;
}

/** The counted checks whose definition names one of the subject's terms. */
export function subjectChecks(subject: Mapping['subject']): string[] {
  const escaped = subject.terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const term = new RegExp(`\\b(?:${escaped.join('|')})\\b`, 'i');
  return getCountedCheckIds()
    .filter((id) => {
      const d = CHECK_DEFINITIONS[id];
      const text = [id, getAttackClass(id), d?.name, ...(d?.altNames ?? []), d?.category, d?.description, d?.why, d?.fix];
      return term.test(text.filter(Boolean).join('\n'));
    })
    .sort();
}

export function deriveFrom(snapshot: Snapshot, mapping: Mapping): Derived {
  const mapped = new Set(mapping.sections.flatMap((s) => s.checks.map((c) => c.id)));
  const covering = new Set(
    mapping.sections.flatMap((s) => s.checks.filter((c) => COVERING.has(c.relation)).map((c) => c.id)),
  );
  const uncovered = mapping.sections.filter((s) => !s.checks.some((c) => COVERING.has(c.relation)));
  const subject = subjectChecks(mapping.subject);
  const unmapped = subject.filter((id) => !mapped.has(id));
  return {
    counts: {
      headings: snapshot.headings.length,
      sections: mapping.sections.length,
      sectionsCovered: mapping.sections.length - uncovered.length,
      sectionsNoCheckCovers: uncovered.length,
      sectionsWithNoCheckAtAll: uncovered.filter((s) => s.checks.length === 0).length,
      checksMapped: mapped.size,
      checksThatCover: covering.size,
      subjectChecks: subject.length,
      subjectChecksMapped: subject.length - unmapped.length,
      subjectChecksInNoSection: unmapped.length,
    },
    sectionsNoCheckCovers: uncovered.map((s) => ({ id: s.id, title: s.title, relatedChecks: s.checks.map((c) => c.id) })),
    subjectChecksInNoSection: unmapped.map((id) => ({ id, name: CHECK_DEFINITIONS[id]?.name ?? id })),
  };
}

export function renderMapping(snapshot: Snapshot, mapping: Mapping): string {
  const { derived: _previous, ...written } = mapping;
  return `${JSON.stringify({ ...written, derived: deriveFrom(snapshot, mapping) }, null, 2)}\n`;
}

const plural = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;

export function renderPage(snapshot: Snapshot, mapping: Mapping): string {
  const { source } = snapshot;
  const { counts, sectionsNoCheckCovers, subjectChecksInNoSection } = deriveFrom(snapshot, mapping);
  const { label } = mapping.subject;
  const anchors = new Map(snapshot.headings.map((h) => [h.id, h.anchor]));
  const link = (s: { id: string; title: string }): string => `[${s.title}](${source.page}#${anchors.get(s.id)})`;
  const code = (ids: string[]): string => ids.map((id) => `\`${id}\``).join(', ');
  const dir = `mappings/${source.id}`;
  const rows = mapping.sections.flatMap((s) =>
    s.checks.length === 0
      ? [`| ${link(s)} | none | | |`]
      : s.checks.map((c) => `| ${link(s)} | \`${c.id}\` | ${c.relation} | ${c.why} |`),
  );
  return `<!-- Generated by \`npx tsx scripts/section-mapping.ts\` from ${dir}/. Do not edit by hand. -->

# ${source.title}: which checks detect what

Snapshot of the page's headings: read ${source.readAt}${source.version ? `, page version ${source.version}` : ''}, at commit [\`${source.commit.slice(0, 12)}\`](https://github.com/${source.repository}/blob/${source.commit}/${source.path}) of ${source.committedAt.slice(0, 10)}.

This page maps HackMyAgent's checks to the sections of [${source.title}](${source.page}). It is written by this project from each check's own code and tests. The section names link to the outside page, which may have changed since the snapshot.

## Counts

| What | Count |
|------|-------|
| Sections that ask something of an implementer | ${counts.sections} |
| Sections at least one check covers, in full or in part | ${counts.sectionsCovered} |
| Sections no check covers | ${counts.sectionsNoCheckCovers} |
| Of those, sections with no related check either | ${counts.sectionsWithNoCheckAtAll} |
| Checks mapped to a section, under any relation | ${counts.checksMapped} |
| Checks that cover a section, in full or in part | ${counts.checksThatCover} |
| ${label}-related checks | ${counts.subjectChecks} |
| ${label}-related checks that map to no section | ${counts.subjectChecksInNoSection} |

A check is ${label}-related when its id, category, attack class, name, description, guidance or fix names ${mapping.subject.terms.join(' or ')}. A mapped check need not be ${label}-related.

## Relations

${Object.entries(RELATIONS).map(([name, meaning]) => `- **${name}**: ${meaning}`).join('\n')}

## Mapping

| Section | Check | Relation | What it detects |
|---------|-------|----------|-----------------|
${rows.join('\n')}

Run \`hackmyagent explain <check id>\` for a check's full description and fix.

## Sections no check covers

${plural(sectionsNoCheckCovers.length, 'section')}. A related check is one the mapping lists under the section without a covering relation.

| Section | Related checks |
|---------|----------------|
${sectionsNoCheckCovers.map((s) => `| ${link(s)} | ${s.relatedChecks.length === 0 ? 'none' : code(s.relatedChecks)} |`).join('\n')}

## ${label}-related checks that map to no section

${plural(subjectChecksInNoSection.length, 'check')}. Each detects a condition that no section of the page asks about.

| Check | Name |
|-------|------|
${subjectChecksInNoSection.map((c) => `| \`${c.id}\` | ${c.name} |`).join('\n')}

## Headings not mapped

${mapping.asksNothing.map((e) => `- ${snapshot.headings.find((h) => h.id === e.id)?.title ?? e.id}: ${e.reason}`).join('\n')}

## How this page is kept

- [\`${dir}/snapshot.json\`](../${dir}/snapshot.json) holds the page's headings and anchors, the commit they were read at, and a hash. It holds none of the page's text.
- [\`${dir}/mapping.json\`](../${dir}/mapping.json) holds the mapping. Each entry names the file of this repository whose code or test shows what the check detects.
- \`npx tsx scripts/section-mapping.ts\` writes the counts, both lists and this page. A test fails when they are out of date, when a mapped check does not exist or is retired, and when a mapped section is not in the snapshot.
- \`npx tsx scripts/section-mapping.ts --compare\` reads the outside page again and reports the sections added, removed or renamed since the snapshot. It needs the network and is not part of the tests.
`;
}

export function readSource(root: string, id: string): { snapshot: Snapshot; mapping: Mapping } {
  const read = (name: string): unknown => JSON.parse(fs.readFileSync(path.join(root, 'mappings', id, name), 'utf8'));
  return { snapshot: read('snapshot.json') as Snapshot, mapping: read('mapping.json') as Mapping };
}

export function sourceIds(root: string): string[] {
  return fs
    .readdirSync(path.join(root, 'mappings'), { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();
}

/** The files this script writes for a source: root-relative path and text. */
export function renderedFiles(root: string, id: string): Array<{ file: string; text: string }> {
  const { snapshot, mapping } = readSource(root, id);
  return [
    { file: `mappings/${id}/mapping.json`, text: renderMapping(snapshot, mapping) },
    { file: `docs/${id}.md`, text: renderPage(snapshot, mapping) },
  ];
}

/** Ends the run: 1 for a mapping that is refused or out of date, 2 for a run that could not be done. */
class Stop extends Error {
  constructor(message: string, readonly code: 1 | 2 = 2) {
    super(message);
  }
}

async function get(url: string): Promise<Buffer> {
  let response: Response;
  try {
    response = await fetch(url, { headers: { 'User-Agent': 'section-mapping' } });
  } catch (error) {
    throw new Stop(`could not read ${url}: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!response.ok) throw new Stop(`could not read ${url}: HTTP ${response.status}`);
  return Buffer.from(await response.arrayBuffer());
}

const rawUrl = (source: Snapshot['source'], ref: string): string =>
  `https://raw.githubusercontent.com/${source.repository}/${ref}/${source.path}`;

/** Read the page again and report. Returns true when a section changed. */
async function compare(root: string, id: string): Promise<boolean> {
  const { source, headings } = JSON.parse(
    fs.readFileSync(path.join(root, 'mappings', id, 'snapshot.json'), 'utf8'),
  ) as Snapshot;
  const page = await get(rawUrl(source, source.branch));
  const now = readHeadings(page.toString('utf8'));
  const { added, removed, renamed } = compareHeadings(headings, now);
  const say = (line: string): void => void process.stdout.write(`${id}: ${line}\n`);
  say(`snapshot read ${source.readAt} at ${source.commit}; page read now from ${source.repository} ${source.branch}`);
  for (const h of added) say(`added    ${h}`);
  for (const h of removed) say(`removed  ${h}`);
  for (const h of renamed) say(`renamed  ${h.from} -> ${h.to}`);
  const changed = added.length + removed.length + renamed.length > 0;
  if (!changed) {
    if (headingsSha256(now) !== headingsSha256(headings)) say('no section added, removed or renamed; their order or level changed');
    else if (sha256(page) !== source.pageSha256) say(`${now.length} headings unchanged; the text under them changed`);
    else say(`${now.length} headings and the text under them unchanged`);
  }
  // A new version of the page is a new directory, which the comparison above
  // does not read, so it is reported by name.
  if (source.version !== undefined) {
    const parent = source.path.slice(0, source.path.indexOf(`/${source.version}/`));
    const listing = JSON.parse(
      (await get(`https://api.github.com/repos/${source.repository}/contents/${parent}?ref=${source.branch}`)).toString('utf8'),
    ) as Array<{ name: string; type: string }>;
    const newer = listing.filter((e) => e.type === 'dir' && /^\d{4}-\d{2}-\d{2}$/.test(e.name) && e.name > source.version!);
    say(newer.length === 0 ? `${source.version} is the newest dated version` : `newer dated version: ${newer.map((e) => e.name).join(', ')}`);
  }
  return changed;
}

async function takeSnapshot(root: string, id: string, commit?: string): Promise<void> {
  const file = path.join(root, 'mappings', id, 'snapshot.json');
  const { source } = JSON.parse(fs.readFileSync(file, 'utf8')) as Snapshot;
  const api = `https://api.github.com/repos/${source.repository}/commits`;
  const found = commit
    ? JSON.parse((await get(`${api}/${commit}`)).toString('utf8'))
    : JSON.parse((await get(`${api}?sha=${source.branch}&path=${source.path}&per_page=1`)).toString('utf8'))[0];
  if (!found?.sha) throw new Stop(`no commit of ${source.repository} holds ${source.path}`);
  const page = await get(rawUrl(source, found.sha));
  const headings = readHeadings(page.toString('utf8'));
  if (headings.length === 0) throw new Stop(`${source.path} has no headings`);
  const snapshot: Snapshot = {
    schemaVersion: 1,
    source: {
      ...source,
      commit: found.sha,
      committedAt: found.commit.committer.date,
      readAt: new Date().toISOString().slice(0, 10),
      pageSha256: sha256(page),
    },
    headingsSha256: headingsSha256(headings),
    headings,
  };
  fs.writeFileSync(file, `${JSON.stringify(snapshot, null, 2)}\n`);
  process.stdout.write(`wrote mappings/${id}/snapshot.json: ${headings.length} headings at ${found.sha}\n`);
}

function writeOrCheck(root: string, id: string, check: boolean): void {
  const { snapshot, mapping } = readSource(root, id);
  const problems = problemsOf(snapshot, mapping, id);
  if (problems.length > 0) throw new Stop(`the mapping is refused\n${problems.map((p) => `  ${p}`).join('\n')}`, 1);
  for (const { file, text } of renderedFiles(root, id)) {
    const full = path.join(root, file);
    if (!check) {
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, text);
    } else if (!fs.existsSync(full) || fs.readFileSync(full, 'utf8') !== text) {
      throw new Stop(`${file} is not what this script writes; run npx tsx scripts/section-mapping.ts`, 1);
    }
  }
  const { counts, sectionsNoCheckCovers, subjectChecksInNoSection } = deriveFrom(snapshot, mapping);
  const lines = [
    ...Object.entries(counts).map(([name, n]) => `${name}: ${n}`),
    'sections no check covers:',
    ...sectionsNoCheckCovers.map((s) => `  ${s.title} (related: ${s.relatedChecks.join(', ') || 'none'})`),
    `${mapping.subject.label}-related checks that map to no section:`,
    ...subjectChecksInNoSection.map((c) => `  ${c.id} ${c.name}`),
  ];
  process.stdout.write(`${id}: ${check ? 'up to date' : 'written'}\n${lines.map((l) => `  ${l}`).join('\n')}\n`);
}

async function main(argv: string[]): Promise<number> {
  const options: Record<string, string | true> = {};
  for (let i = 0; i < argv.length; i++) {
    const name = argv[i];
    if (['--check', '--compare', '--snapshot'].includes(name)) options[name] = true;
    else if (['--source', '--root', '--commit'].includes(name) && argv[i + 1] !== undefined) options[name] = argv[++i];
    else throw new Stop(`unknown argument ${name}`);
  }
  if (['--check', '--compare', '--snapshot'].filter((mode) => options[mode]).length > 1) throw new Stop('--check, --compare and --snapshot are separate runs');
  const commit = options['--commit'] as string | undefined;
  if (commit !== undefined && (!options['--snapshot'] || !/^[0-9a-f]{40}$/.test(commit))) {
    throw new Stop('--commit takes a 40-character commit sha, with --snapshot');
  }
  const root = path.resolve((options['--root'] as string | undefined) ?? REPO_ROOT);
  const known = sourceIds(root);
  const ids = options['--source'] ? [options['--source'] as string] : known;
  let changed = false;
  for (const id of ids) {
    if (!known.includes(id)) throw new Stop(`no source ${id} under mappings/`);
    if (options['--compare']) changed = (await compare(root, id)) || changed;
    else if (options['--snapshot']) await takeSnapshot(root, id, commit);
    else writeOrCheck(root, id, options['--check'] === true);
  }
  return changed ? 1 : 0;
}

if (process.argv[1] && path.basename(process.argv[1]) === 'section-mapping.ts') {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (error: unknown) => {
      if (!(error instanceof Stop)) throw error;
      process.stderr.write(`section-mapping: ${error.message}\n`);
      process.exitCode = error.code;
    },
  );
}
