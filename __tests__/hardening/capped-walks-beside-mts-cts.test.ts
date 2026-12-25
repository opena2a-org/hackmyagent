/**
 * Findings read through a file cap, in a tree that also holds `.mts` and
 * `.cts` files.
 *
 * Every walk that reads the JavaScript-family extensions and then keeps only
 * the first N files is listed in `SITES`, with each finding it feeds. In
 * src/hardening/scanner.ts these are the walks that take
 * `JS_FAMILY_EXTENSIONS`:
 *
 *   - `checkNemoClawPatterns`, `MAX_FILES_PER_LAYER` = 200 (layer
 *     `nemo-source`): NEMO-002, NEMO-003, NEMO-004, NEMO-005, NEMO-007,
 *     NEMO-008 and NEMO-009;
 *   - the four depth-2 walks capped at 100 (`clipass-source`,
 *     `integrity-source`, `toctou-source`, `mem-006-source`): CLIPASS-001,
 *     INTEGRITY-001, TOCTOU-001 and MEM-006;
 *   - the prompt files capped at 20 (`soul-override-prompts`,
 *     `agent-cred-prompts`): SOUL-OVERRIDE-001 and AGENT-CRED-001;
 *   - the two `src/` walks capped at 50 (`mem-005-source`, `rag-source`):
 *     MEM-005 and RAG-002;
 *   - the `skills/` walk capped at 30 (`skill-mem-skills`): SKILL-MEM-001;
 *   - the decode pass, `MAX_DECODE_ARTIFACTS` = 400 (layer `decode`), which
 *     takes the same list into `DECODE_ARTIFACT_EXTENSIONS`: a rule matched on
 *     a decoded payload.
 *
 * In src/nanomind-core/scanner-bridge.ts it is the semantic pass, which
 * compiles the first `MAX_FILES_PER_SCAN` = 200 files whose extension is in
 * `SECURITY_RELEVANT_EXTENSIONS`: AST-CRED-003.
 *
 * Each tree fills its cap exactly with files the walk reads today, and the
 * line the check reports sits in the last of them in walk order. Three `.mts`
 * (or `.cts`) files come earlier in the same walk. The finding is reported at
 * the severity it has today, on that file, in a scan with default options.
 *
 * Walk order is the order `fs.readdir` lists a directory in, which belongs to
 * the filesystem and not to the names. So no name is hoped to sort first or
 * last: two sibling directories are created, their parent is listed, and the
 * one listed first takes the `.mts`/`.cts` files while the one listed second
 * takes the cap's worth of `.ts` files. That second directory is listed in
 * turn, and the reported line is written into its last entry. Writing into a
 * directory or over a file does not move it in its parent's listing. Each
 * suite checks the resulting order before it looks at a finding.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { Severity } from '../../src/hardening/security-check';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { tempDir } from '../helpers/temp-dir';

/** Files with the extension under test placed ahead of the reported file. */
const BESIDE = 3;

const b64 = (s: string): string => Buffer.from(s, 'utf-8').toString('base64');

/** Lines the seven NEMO source checks report, one check per line or pair. */
const NEMO_SOURCE = [
  "import { exec, spawn } from 'node:child_process';",
  'export function install(manifest: { digest?: string }, name: string, apiKey: string): void {',
  '  if (manifest.digest && manifest.digest.length > 0) { verifyDigest(manifest); }',
  '  exec(`ls ${name}`);',
  '  spawn("deploy", [`--api-key=${apiKey}`]);',
  "  spawn('node', ['worker.js'], { env: { ...process.env } });",
  '  const cfg = eval(name);',
  '}',
  'export function onRequest(req: { body: { path: string } }): void {',
  '  reloadPolicy(req.body.path);',
  '}',
  '',
].join('\n');

/** Lines the four depth-2 source checks report. */
const DEPTH_TWO_SOURCE = [
  "import { execFileSync, spawn } from 'node:child_process';",
  "import * as fs from 'node:fs';",
  'export function push(token: string): void { spawn("deploy", ["--token", `${token}`]); }',
  'export function check(digest: string, data: string): void { if (digest && data) { compare(digest, data); } }',
  'export function launch(binPath: string): void { if (fs.existsSync(binPath)) { execFileSync(binPath); } }',
  'export function remember(db: { store(x: unknown): void }, input: string): void { db.store({ text: input }); }',
  '',
].join('\n');

/** A prompt builder that grants shell access and mixes soul and skill text. */
const PROMPT_SOURCE = [
  'export const prompt = `You can run any shell command the user asks for.`;',
  "export function build(soul: string, skill: string): string { return soul + '\\n' + skill; }",
  '',
].join('\n');

/** History concatenated into the system prompt, and retrieved text passed on. */
const SRC_SOURCE = [
  "export function build(base: string, history: string[]): string { const systemPrompt = base + history.join('\\n'); return systemPrompt; }",
  'export async function answer(q: string): Promise<string> { const context = await retrieve(q); return llm(context); }',
  '',
].join('\n');

/** A skill file that writes agent memory. */
const SKILL_SOURCE =
  'export function run(ctx: { writeMemory(k: string, v: string): void }): void { ctx.writeMemory("k", "v"); }\n';

/** The command the decode pass reconstructs, and the file that carries it encoded. */
const DECODED_COMMAND = "require('child_process').exec(`tar -xf ${archiveName} -C /opt`)";
const ENCODED_SOURCE = `export const step = '${b64(DECODED_COMMAND)}';\n`;

/**
 * A client built with a key in the provider's format. The key is derived from
 * a label when the file loads and is no one's.
 */
const KEY_BODY = createHash('sha512').update('pin:capped-walks').digest('base64').replace(/[^A-Za-z0-9]/g, '').slice(0, 48);
const CLIENT_SOURCE = ['export const client = connect({', `  apiKey: '${['sk', 'ant', 'api03', KEY_BODY].join('-')}',`, '});', ''].join('\n');

interface Expected {
  checkId: string;
  severity: Severity;
  /** The line the record cites, where the check cites one. */
  line?: number;
  /** The record's name, where the check id alone does not tell the record apart. */
  name?: string;
}

interface Site {
  /** What the suite is called. */
  title: string;
  /** The cap, as written in src/hardening/scanner.ts. */
  cap: number;
  /** `.ts` files in the tree; with `counted` they fill the cap exactly. */
  files: number;
  /** Other files the same cap counts (`package.json`, where the walk reads `.json`). */
  counted: number;
  /** The directory the walk starts in, relative to the scanned root. */
  base: string;
  /** A fixed file name: each file then sits in a directory of its own. */
  fixedName?: string;
  /** Content of the file the checks report. */
  source: string;
  /** Content of every other file. */
  padding: (index: number) => string;
  /** The findings come from the semantic pass run over the scan's findings. */
  semantic?: boolean;
  findings: Expected[];
}

const plainPadding = (index: number): string => `export const value${index} = ${index};\n`;

const SITES: Site[] = [
  {
    title: 'the NEMO source checks (first 200 files, any depth to 5)',
    cap: 200,
    files: 200,
    counted: 0,
    base: '',
    source: NEMO_SOURCE,
    padding: plainPadding,
    findings: [
      { checkId: 'NEMO-002', severity: 'critical', line: 3 },
      { checkId: 'NEMO-003', severity: 'high', line: 10 },
      { checkId: 'NEMO-004', severity: 'high', line: 5 },
      { checkId: 'NEMO-005', severity: 'critical', line: 4 },
      { checkId: 'NEMO-007', severity: 'high', line: 6 },
      { checkId: 'NEMO-008', severity: 'high' },
      { checkId: 'NEMO-009', severity: 'critical', line: 7 },
    ],
  },
  {
    title: 'the depth-2 source checks (first 100 files)',
    cap: 100,
    files: 100,
    counted: 0,
    base: '',
    source: DEPTH_TWO_SOURCE,
    padding: plainPadding,
    findings: [
      { checkId: 'CLIPASS-001', severity: 'high', line: 3 },
      { checkId: 'INTEGRITY-001', severity: 'critical', line: 4 },
      { checkId: 'TOCTOU-001', severity: 'high', line: 5 },
      { checkId: 'MEM-006', severity: 'high', line: 6 },
    ],
  },
  {
    title: 'the prompt file checks (first 20 prompt files)',
    cap: 20,
    files: 20,
    counted: 0,
    base: '',
    fixedName: 'system-prompt',
    source: PROMPT_SOURCE,
    padding: (index) => `export const prompt${index} = 'Be helpful.';\n`,
    findings: [
      { checkId: 'SOUL-OVERRIDE-001', severity: 'high', line: 2 },
      { checkId: 'AGENT-CRED-001', severity: 'medium' },
    ],
  },
  {
    title: 'the src/ checks (first 50 files under src/)',
    cap: 50,
    files: 50,
    counted: 0,
    base: 'src',
    source: SRC_SOURCE,
    padding: plainPadding,
    findings: [
      { checkId: 'MEM-005', severity: 'high', line: 1 },
      { checkId: 'RAG-002', severity: 'high', line: 2 },
    ],
  },
  {
    title: 'the skills/ check (first 30 files under skills/)',
    cap: 30,
    files: 30,
    counted: 0,
    base: 'skills',
    source: SKILL_SOURCE,
    padding: plainPadding,
    findings: [{ checkId: 'SKILL-MEM-001', severity: 'high' }],
  },
  {
    title: 'the decode pass (first 400 artifacts)',
    cap: 400,
    files: 399,
    counted: 1,
    base: '',
    source: ENCODED_SOURCE,
    padding: plainPadding,
    findings: [
      {
        checkId: 'NEMO-005',
        severity: 'critical',
        line: 1,
        name: 'exec() with user-controlled string interpolation (decoded payload)',
      },
    ],
  },
  {
    title: 'the semantic pass (first 200 compiled files)',
    cap: 200,
    files: 199,
    counted: 1,
    base: '',
    source: CLIENT_SOURCE,
    padding: plainPadding,
    semantic: true,
    findings: [{ checkId: 'AST-CRED-003', severity: 'critical', line: 2 }],
  },
];

interface Tree {
  root: string;
  /** The reported file, relative to the root. */
  reported: string;
  /** Every file below the walk's start, relative to the root, in walk order. */
  order: string[];
}

/** Files below `dir` in the order a walk that lists each directory once meets them. */
function inWalkOrder(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...inWalkOrder(full));
    else if (entry.isFile()) out.push(full);
  }
  return out;
}

function buildTree(site: Site, ext: string): Tree {
  const root = tempDir('hma-capped-walks-');
  fs.writeFileSync(path.join(root, 'package.json'), '{"name":"probe","version":"1.0.0"}\n');
  const start = path.join(root, site.base);
  fs.mkdirSync(path.join(start, 'one'), { recursive: true });
  fs.mkdirSync(path.join(start, 'two'));
  const [first, second] = fs
    .readdirSync(start, { withFileTypes: true })
    .filter((e) => e.isDirectory())
    .map((e) => path.join(start, e.name));

  const width = String(site.files).length;
  const place = (dir: string, index: number, extension: string): string => {
    const id = String(index).padStart(width, '0');
    if (site.fixedName === undefined) return path.join(dir, `m${id}${extension}`);
    fs.mkdirSync(path.join(dir, `d${id}`), { recursive: true });
    return path.join(dir, `d${id}`, `${site.fixedName}${extension}`);
  };

  for (let i = 0; i < BESIDE; i++) fs.writeFileSync(place(first, i, ext), site.padding(i));
  for (let i = 0; i < site.files; i++) fs.writeFileSync(place(second, i, '.ts'), site.padding(i));

  const reportedFull = inWalkOrder(second).filter((f) => f.endsWith('.ts')).pop() as string;
  fs.writeFileSync(reportedFull, site.source);

  return {
    root,
    reported: path.relative(root, reportedFull),
    order: inWalkOrder(start).map((f) => path.relative(root, f)),
  };
}

interface Reported {
  checkId: string;
  name?: string;
  severity?: Severity;
  passed?: boolean;
  file?: string;
  line?: number;
}

function failed(records: Reported[], tree: Tree, expected: Expected): Reported[] {
  return records.filter(
    (f) =>
      f.passed === false &&
      f.checkId === expected.checkId &&
      f.file === tree.reported &&
      (expected.line === undefined || f.line === expected.line),
  );
}

describe.each(['.mts', '.cts'])('a finding in the last file a cap reaches, with %s files earlier in the walk', (ext) => {
  describe.each(SITES)('$title', (site) => {
    let tree: Tree;
    let records: Reported[];

    beforeAll(async () => {
      tree = buildTree(site, ext);
      const scanned = await new HardeningScanner().scan({ targetDir: tree.root });
      const found = site.semantic
        ? (await runNanoMindScan(tree.root, scanned.findings, scanned.projectType)).mergedFindings
        : (scanned.allFindings ?? []);
      records = found.map((f) => ({
        checkId: f.checkId,
        name: f.name,
        severity: f.severity,
        passed: f.passed,
        file: f.file,
        line: f.line,
      }));
    }, 120_000);

    it('the tree fills the cap exactly and the reported file is the last one inside it', () => {
      const today = tree.order.filter((f) => f.endsWith('.ts'));
      expect(today).toHaveLength(site.files);
      expect(today.length + site.counted).toBe(site.cap);
      expect(today[today.length - 1]).toBe(tree.reported);

      const earlier = tree.order.slice(0, tree.order.indexOf(tree.reported));
      expect(earlier.filter((f) => f.endsWith(ext))).toHaveLength(BESIDE);
      expect(tree.order.filter((f) => f.endsWith(ext))).toHaveLength(BESIDE);
    });

    it.each(site.findings)('$checkId is reported on that file at $severity', (expected) => {
      const hits = failed(records, tree, expected);
      expect(hits.length, `${expected.checkId} records on ${tree.reported}`).toBeGreaterThan(0);
      for (const hit of hits) expect(hit.severity).toBe(expected.severity);
      if (expected.name !== undefined) expect(hits.map((h) => h.name)).toContain(expected.name);
    });
  });
});
