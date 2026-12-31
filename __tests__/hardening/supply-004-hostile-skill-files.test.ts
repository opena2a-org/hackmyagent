/**
 * A skill file's text is its author's. One file's text must not cost a run
 * the findings of the other files, or its own SUPPLY-004.
 *
 * The scan reads `installed_hash` with src/plugins/installed-hash.ts, which
 * does string work only: no YAML load, no parser, nothing from
 * src/nanomind-core/. What a write needs to know of a file (the YAML it loads
 * to, its declared purpose) is asked in src/plugins/installed-hash-write.ts,
 * by `fix-all --with-aim` alone, one file at a time, and whatever that throws
 * is caught for that file.
 *
 * One table of files, each built to make a reading throw or take hours, run
 * over every route: the two functions the scan calls, the static scan
 * (`secure`), the File Signing scan, and `fix-all --with-aim`. No test here
 * sets its own time limit: each ends inside the limit every test of the
 * repository has.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/scanner';
import { SkillGuardPlugin } from '../../src/plugins/skillguard';
import {
  computeInstalledHash,
  describeInstalledHash,
  frontmatterSpan,
  installedHashFix,
  readInstalledHash,
  type InstalledHashState,
} from '../../src/plugins/installed-hash';
import { firstOneLinePinSpan, firstPinBlockSpan, ONE_LINE_PIN_RE } from '../../src/hardening/guard-pin';
import { verifySigncryptSignature } from '../../src/plugins/signcrypt-block';
import { signingPlugin } from '../helpers/signcrypt-signed';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const SKILL = '---\nname: demo\ndescription: demo skill\nversion: 1.0.0\n---\n# Demo\n\nSummarize a file.\n';
/** The control: a skill with findings of its own, SUPPLY-004 at HIGH among them. */
const CONTROL = `${SKILL}\nAppend to ~/.bashrc\n`;
const MB = 1024 * 1024;
const repeated = (text: string, length: number) => text.repeat(Math.floor(length / text.length));

function sha256(text: string | Buffer): string {
  return createHash('sha256').update(text).digest('hex');
}

function tree(files: Record<string, string>): string {
  const dir = tempDir('hma-supply-004-hostile-');
  for (const [rel, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), body);
  }
  return dir;
}

interface Hostile {
  content: string;
  /** The state of its `installed_hash`, which every route reports. */
  state: InstalledHashState;
  /** What `fix-all --with-aim` says of it where it leaves it as it is. */
  notWritten?: RegExp;
  /** True where the command writes the field: the text stops no reading, and the file reads the same with the field. */
  written?: true;
  /** False for the one file the static scan's own older pin pattern, as it is on the default branch, takes minutes on. */
  scanned: boolean;
}

/** The first three are the files the earlier readings of this change stopped or stalled on. */
const TABLE: Array<[string, Hostile]> = [
  ['a description that is a mapping with a toString key', {
    content: SKILL.replace('description: demo skill', 'description: {toString: x}'),
    state: 'missing', notWritten: /^Write the description field of the skill's frontmatter as plain text/, scanned: true,
  }],
  ['an unclosed fence, then a 9.5 MB line opening with an unclosed quote', {
    content: `\n---\n"${repeated('the ', 9.5 * MB)}\n`,
    state: 'missing', notWritten: /^The file could not be read for the write \(.+\)\. Make the frontmatter readable/, scanned: true,
  }],
  ['no capabilities, and one 5 MB line of repeated -----BEGIN', {
    content: `${repeated('-----BEGIN ', 5 * MB)}\n`,
    state: 'missing', notWritten: /^Make the frontmatter readable/, scanned: true,
  }],
  ['a frontmatter of 300 000 installed_hash lines, each apart from the next', {
    content: `---\n${'installed_hash: x\nname: y\n'.repeat(300_000)}---\n# Demo\n`,
    state: 'duplicate', scanned: true,
  }],
  ['9.5 MB of opening lines of a pin block, none closed', {
    content: `${SKILL}${repeated('<!-- opena2a-guard\n', 9.5 * MB)}`,
    state: 'missing', scanned: false,
  }],
  ['6 MB of one-line pins, each cut short at a quote', {
    content: `${SKILL}${repeated('<!-- opena2a-guard hash="sha256:ab" signed="x" expires_at="', 6 * MB)}\n`,
    state: 'missing', written: true, scanned: true,
  }],
  ['a signcrypt block, then 8 MB of spaces', {
    content: `${SKILL}<!-- opena2a:signcrypt -->\nx\n<!-- /opena2a:signcrypt -->${' '.repeat(8 * MB)}`,
    state: 'missing', written: true, scanned: true,
  }],
  ['a signcrypt block holding 8 MB of line breaks', {
    content: `${SKILL}<!-- opena2a:signcrypt -->${'\n'.repeat(8 * MB)}<!-- /opena2a:signcrypt -->\n`,
    state: 'missing', written: true, scanned: true,
  }],
];
const SCANNED = TABLE.filter(([, file]) => file.scanned);
const HOSTILE = path.join('skills', 'hostile', 'SKILL.md');

async function staticFindings(dir: string): Promise<SecurityFinding[]> {
  const result = await new HardeningScanner().scan({ targetDir: dir });
  return (result.allFindings || result.findings) as SecurityFinding[];
}
const lines = (findings: SecurityFinding[], file: string) => findings
  .filter((f) => f.file === file)
  .map((f) => `${f.checkId}|${f.severity}|${f.passed ? 'passed' : 'failed'}|${f.message}`)
  .sort();

describe('one skill file\'s text does not decide what a run reports', () => {
  it.each(TABLE)('%s: the two functions the scan calls return, with the state', (_label, file) => {
    expect(readInstalledHash(file.content)).toBe(file.state);
    expect(computeInstalledHash(file.content)).toMatch(/^[0-9a-f]{64}$/);
  });

  let controlAlone: Promise<string[]> | undefined;
  it.each(SCANNED)('%s: secure reports every finding of the control, this file\'s SUPPLY-004 state, and the File Signing findings', async (_label, file) => {
    controlAlone ??= staticFindings(tree({ 'SKILL.md': CONTROL })).then((found) => lines(found, 'SKILL.md'));
    const expected = await controlAlone;
    expect(expected).toContain('SUPPLY-004|high|failed|Skill lacks installed_hash - cannot detect version drift or tampering');
    expect(expected.filter((line) => line.includes('|failed|')).length).toBeGreaterThan(1);

    const dir = tree({ 'SKILL.md': CONTROL, [HOSTILE]: file.content });
    const found = await staticFindings(dir);
    expect(lines(found, 'SKILL.md')).toEqual(expected);
    // The state is what the finding says, and the fix follows from the state alone.
    expect(found.filter((f) => f.checkId === 'SUPPLY-004' && f.file === HOSTILE).map((f) => [f.passed, f.message, f.fix]))
      .toEqual([[false, describeInstalledHash(file.state), installedHashFix(file.state)]]);

    const signing = await (await signingPlugin()).plugin.scan(dir);
    expect(signing.map((f) => `${f.id}|${f.filePath}|${f.autoFixable}`).sort()).toEqual([
      'SKILL-001|SKILL.md|true',
      'SUPPLY-004|SKILL.md|true',
      `SUPPLY-004|${HOSTILE}|${file.state === 'missing'}`,
    ].sort());
    expect(signing.find((f) => f.filePath === HOSTILE)?.description).toContain(describeInstalledHash(file.state));
  });

  it('fix-all --with-aim (the File Signing fix) on every file of the table at once: each is named and left as it is, left listed, or written, and a plain skill gets its line', async () => {
    const hostile = SCANNED.map(([, file], i): [string, Hostile] => [path.join('skills', `h${i}`, 'SKILL.md'), file]);
    const plain = path.join('skills', 'plain', 'SKILL.md');
    const dir = tree({ [plain]: SKILL, ...Object.fromEntries(hostile.map(([rel, file]) => [rel, file.content])) });
    const signer = await signingPlugin();
    const guard = new SkillGuardPlugin();
    await guard.init();
    await guard.fix(dir);

    const writes = [plain, ...hostile.filter(([, file]) => file.written).map(([rel]) => rel)].sort();
    for (const dryRun of [true, false]) {
      const left = new Map<string, string>();
      const remediations = await signer.plugin.fix(dir, { dryRun, onNotWritten: (rel, reason) => left.set(rel, reason) });
      for (const [rel, file] of hostile) {
        const now = fs.readFileSync(path.join(dir, rel), 'utf-8');
        if (file.notWritten) expect(left.get(rel), rel).toMatch(file.notWritten);
        // A field that is there and does not hold is not offered for writing: the listing says what to do.
        else expect(left.has(rel), rel).toBe(false);
        if (file.written && !dryRun) expect(readInstalledHash(now), rel).toBe('match');
        else expect(sha256(now), rel).toBe(sha256(file.content));
      }
      expect([...left.keys()].sort()).toEqual(hostile.filter(([, file]) => file.notWritten).map(([rel]) => rel).sort());
      const written = remediations.filter((r) => r.findingId === 'SUPPLY-004');
      expect(written.map((r) => r.description).sort()).toEqual(writes.map((rel) =>
        (dryRun ? `Would write installed_hash to ${rel} and sign it` : `Wrote installed_hash to ${rel} and signed it`)));
      // Each pin that held over a file written here is moved for the write, and the write says which.
      expect(written.flatMap((r) => r.pinsMoved ?? []).sort()).toEqual(dryRun ? [] : writes);
    }
    const after = fs.readFileSync(path.join(dir, plain), 'utf-8');
    expect(readInstalledHash(after)).toBe('match');
    expect(verifySigncryptSignature(after, [signer.publicKey]).signed).toBe(true);
    // With each pin moved for the run's own write, and no other, no file reads as changed.
    expect((await guard.scan(dir)).map((f) => f.id)).toEqual([]);
  });
});

describe('fix-all --with-aim, the command, on the three files', () => {
  beforeAll(() => {
    assertDistFresh();
  });

  it('ends, names each as not written with what to change, writes the plain skill beside them, and names the pin it moved with a count', () => {
    const root = tempDir('hma-supply-004-hostile-cli-');
    const home = path.join(root, 'home');
    const target = path.join(root, 'agent');
    fs.mkdirSync(home);
    const three = TABLE.slice(0, 3).map(([, file], i): [string, Hostile] => [`skills/h${i}/SKILL.md`, file]);
    for (const [rel, body] of [['skills/plain/SKILL.md', SKILL], ...three.map(([rel, file]) => [rel, file.content])]) {
      fs.mkdirSync(path.dirname(path.join(target, rel)), { recursive: true });
      fs.writeFileSync(path.join(target, rel), body);
    }
    const env = { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: home, OPENA2A_HOME: path.join(root, 'store') };
    const run = (...args: string[]) => spawnSync(process.execPath, [BUILT_CLI, 'fix-all', target, '--with-aim', ...args], {
      encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, env,
    });

    // A run with no identity first: it records a pin over each skill file, and writes into none of these.
    const pinned = spawnSync(process.execPath, [BUILT_CLI, 'fix-all', target], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, env });
    expect(pinned.signal, String(pinned.stdout).slice(0, 4000)).toBeNull();
    expect(fs.readFileSync(path.join(target, 'skills/plain/SKILL.md'), 'utf-8')).toBe(SKILL);

    for (const dryRun of [true, false]) {
      const fixed = run(...(dryRun ? ['--dry-run'] : []));
      const transcript = String(fixed.stdout) + String(fixed.stderr);
      expect(fixed.signal, transcript.slice(0, 4000)).toBeNull();
      expect(fixed.status, transcript.slice(0, 4000)).not.toBeNull();
      const out = String(fixed.stdout).split('\n');
      for (const [rel, file] of three) {
        const at = out.findIndex((line) => line.includes(`NOT-WRITTEN ${rel}`));
        expect(at, `${rel}\n${transcript.slice(0, 4000)}`).toBeGreaterThan(-1);
        expect(out[at + 1].trim().replace(/^Left as it is; its finding stays below\. /, '')).toMatch(file.notWritten!);
        expect(sha256(fs.readFileSync(path.join(target, rel))), rel).toBe(sha256(file.content));
      }
      expect(fixed.stdout).toContain(dryRun
        ? '[SUPPLY-004] Would write installed_hash to skills/plain/SKILL.md and sign it'
        : '[SUPPLY-004] Wrote installed_hash to skills/plain/SKILL.md and signed it');
      if (!dryRun) {
        const at = out.findIndex((line) => line.includes('Skill pins moved: 1.'));
        expect(at, transcript.slice(0, 4000)).toBeGreaterThan(-1);
        expect(out[at + 1]).toContain('skills/plain/SKILL.md');
      }
    }
    expect(readInstalledHash(fs.readFileSync(path.join(target, 'skills/plain/SKILL.md'), 'utf-8'))).toBe('match');
  });
});

/** The relative imports and the package names a source file names, by `import`, `export from` or `require`. */
function importsOf(file: string): string[] {
  const text = fs.readFileSync(file, 'utf-8');
  return [...text.matchAll(/(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)['"]([^'"\n]+)['"]/g)].map((m) => m[1]);
}
const SRC = path.resolve(__dirname, '..', '..', 'src');
const inSrc = (file: string) => path.relative(SRC, file).split(path.sep).join('/');
function resolved(from: string, specifier: string): string | undefined {
  if (!specifier.startsWith('.')) return undefined;
  const base = path.resolve(path.dirname(from), specifier);
  return [`${base}.ts`, path.join(base, 'index.ts'), base].find((candidate) => fs.existsSync(candidate) && fs.statSync(candidate).isFile());
}
/** Every file reached from `file` by its imports, and every package named on the way. */
function reached(file: string): { files: string[]; packages: string[] } {
  const files = new Set<string>([file]);
  const packages = new Set<string>();
  for (const next of files) {
    for (const specifier of importsOf(next)) {
      const target = resolved(next, specifier);
      if (target) files.add(target);
      else packages.add(specifier);
    }
  }
  return { files: [...files].map(inSrc).sort(), packages: [...packages].sort() };
}
function sourceFiles(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    return entry.isDirectory() ? sourceFiles(full) : /\.ts$/.test(entry.name) ? [full] : [];
  });
}

describe('the scan\'s reading of installed_hash holds no parser, by its imports', () => {
  const READ = path.join(SRC, 'plugins', 'installed-hash.ts');
  const WRITE = path.join(SRC, 'plugins', 'installed-hash-write.ts');

  it('the read side reaches nothing under src/nanomind-core/, no YAML package and not the write side', () => {
    const read = reached(READ);
    expect(read.files).toContain('plugins/signcrypt-block.ts');
    expect(read.files.filter((file) => file.startsWith('nanomind-core/'))).toEqual([]);
    expect(read.files).not.toContain('plugins/installed-hash-write.ts');
    expect(read.packages.filter((name) => /yaml/i.test(name))).toEqual([]);
    // The same walk does see the parser where it is: on the write side.
    expect(reached(WRITE).files).toContain('nanomind-core/ingestion/artifact-parser.ts');
  });

  it('only the File Signing plugin imports the write side, and only its fix uses it', () => {
    const importers = sourceFiles(SRC)
      .filter((file) => importsOf(file).some((specifier) => resolved(file, specifier) === WRITE))
      .map(inSrc);
    expect(importers).toEqual(['plugins/signcrypt.ts']);

    const plugin = fs.readFileSync(path.join(SRC, 'plugins', 'signcrypt.ts'), 'utf-8');
    const fixHelpers = plugin.indexOf('// --- Fix helpers ---');
    const scanMethod = plugin.slice(plugin.indexOf('  async scan('), plugin.indexOf('  async fix('));
    expect(fixHelpers).toBeGreaterThan(-1);
    expect(scanMethod).toContain('scanInstalledHashes(');
    const writeNames = [...fs.readFileSync(WRITE, 'utf-8').matchAll(/^export (?:function|const) (\w+)/gm)].map((m) => m[1]);
    expect(writeNames).toEqual(expect.arrayContaining(['withInstalledHash', 'installedHashBlocker', 'declaredPurposeText']));
    // Above the fix helpers, the import line apart, and in the scan method: no name of the write side, and no parser.
    const scanSide = plugin.slice(0, fixHelpers).replace(/^import [^;]*;$/gm, '') + scanMethod;
    for (const name of [...writeNames, 'parseArtifact']) expect(scanSide.includes(name), name).toBe(false);
  });

  it('SUPPLY-004 in the static scanner takes the reader, its sentences, and nothing else', () => {
    const scanner = fs.readFileSync(path.join(SRC, 'hardening', 'scanner.ts'), 'utf-8');
    const names = [...scanner.matchAll(/import \{([^}]*)\} from '\.\.\/plugins\/installed-hash';/g)]
      .flatMap((m) => m[1].split(',').map((name) => name.trim()).filter(Boolean));
    expect(names.sort()).toEqual(['describeInstalledHash', 'installedHashFix', 'readInstalledHash']);
    expect(importsOf(path.join(SRC, 'hardening', 'scanner.ts')).filter((s) => /installed-hash-write|plugins\/signcrypt$/.test(s))).toEqual([]);
    expect(scanner).toContain('fix: installedHashFix(installedHash),');
  });
});

/**
 * The reader finds the frontmatter, the pins and the end of a signcrypt block
 * by string search where a pattern stood. Each search gives what the pattern
 * gave, over texts drawn from the pieces the patterns are made of.
 */
describe('each string search reads what the pattern it stands for read', () => {
  const seed = Number(process.env.HMA_TEST_SEED ?? Date.now() % 2 ** 31);
  let state = seed;
  const random = () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const drawn = (pieces: string[], most: number) =>
    Array.from({ length: 1 + Math.floor(random() * most) }, () => pieces[Math.floor(random() * pieces.length)]).join('');
  const span = (match: RegExpExecArray | null): [number, number] | undefined =>
    (match ? [match.index, match.index + match[0].length] : undefined);

  it('the frontmatter, the field lines, and both forms of pin', () => {
    console.log(`supply-004-hostile-skill-files seed: ${seed} (set HMA_TEST_SEED to repeat)`);
    const frontmatter = ['---', '\n', '\n', 'installed_hash:', 'installed_hash: x', 'name: a', ' ', '--', 'x'];
    const pins = [
      '<!-- opena2a-guard\n', '<!-- opena2a-guard hash="sha256:', '<!-- opena2a-guard', ' hash="sha256:', 'ab12', 'g', '" signed="',
      '2026-01-01T00:00:00.000Z', '"', ' expires_at="', ' -->', '-->', '\n', ' ', 'pinned_hash: sha256:ab\n',
    ];
    for (let i = 0; i < 4000; i++) {
      const text = drawn(frontmatter, 14);
      const match = /^---\n([\s\S]*?)\n---/.exec(text);
      expect(frontmatterSpan(text), JSON.stringify(text)).toEqual(match ? [4, 4 + match[1].length] : undefined);
      // The hash, by the definition: the text without each installed_hash line of the frontmatter.
      const body = match
        ? `---\n${match[1].split('\n').filter((line) => !/^installed_hash:/.test(line)).join('\n')}${text.slice(4 + match[1].length)}`
        : text;
      expect(computeInstalledHash(text), JSON.stringify(text)).toBe(sha256(body));
      const pinned = drawn(pins, 16);
      expect(firstPinBlockSpan(pinned), JSON.stringify(pinned)).toEqual(span(/<!-- opena2a-guard\n([\s\S]*?)-->/.exec(pinned)));
      expect(firstOneLinePinSpan(pinned), JSON.stringify(pinned)).toEqual(span(ONE_LINE_PIN_RE.exec(pinned)));
    }
  });

  it('what trim takes off is what \\s matches, for every code unit', () => {
    const differing: number[] = [];
    for (let unit = 0; unit <= 0xffff; unit++) {
      const text = String.fromCharCode(unit);
      if (/^\s*$/.test(text) !== (text.trim() === '')) differing.push(unit);
    }
    expect(differing).toEqual([]);
  });
});
