/**
 * SUPPLY-004 (Version Drift Detection) asked for an `installed_hash`
 * frontmatter field that no command wrote, so the finding on a fresh skill
 * could not be cleared by the remediation it cites, `fix-all --with-aim`.
 *
 * The contract now: the field's value is `sha256:` and the sha256 of the skill
 * file as UTF-8 text, frontmatter included, less an opena2a-guard pin
 * (taken out first, wherever it stands), then less every signcrypt block of
 * the writer's exact form that then stands at the end (one after another
 * until none trails), less its own `installed_hash` line. The signature is a
 * block at the end of the file, not a frontmatter field. `fix-all --with-aim`
 * writes the value, then signs the file again
 * (src/plugins/installed-hash-write.ts), and SUPPLY-004 reads it
 * (src/plugins/installed-hash.ts), both with the one function that computes
 * the hash. SUPPLY-004 reports a skill with no value, and one whose value is
 * not that hash.
 *
 * The scan reports the state of the field and names the command. Whether the
 * command writes into a given file is asked by the command alone, file by
 * file: it names each skill it does not write the field into, with what to
 * change by hand, and says what the run did to that file all the same.
 *
 * The hash below is computed here from the definition, not by the module, so
 * the module cannot agree with itself and still be wrong.
 */
import { describe, it, expect, beforeAll, onTestFinished } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { AIMCore } from '@opena2a/aim-core';
import { HardeningScanner } from '../../src/hardening/scanner';
import { SignCryptPlugin, appendSignatureBlock } from '../../src/plugins/signcrypt';
import { SkillGuardPlugin } from '../../src/plugins/skillguard';
import { findingResolved } from '../../src/plugins/core';
import { verifySigncryptSignature } from '../../src/plugins/signcrypt-block';
import { computeInstalledHash, readInstalledHash } from '../../src/plugins/installed-hash';
import {
  installedHashBlocker as blockerAt,
  declaredPurposeText as purposeAt,
  withInstalledHash,
} from '../../src/plugins/installed-hash-write';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { parseArtifact } from '../../src/nanomind-core/ingestion/artifact-parser';
import { signcryptSigned, signingPlugin, testSigner, trustSigner } from '../helpers/signcrypt-signed';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { guardPinHash, parseGuardPin, repinGuard } from '../../src/hardening/guard-pin';

type Finding = { checkId: string; passed: boolean; message: string; severity: string; file?: string; fix?: string };

const SKILL = '---\nname: demo\ndescription: demo skill\nversion: 1.0.0\n---\n# Demo\n\nSummarize a file.\n';

/** The write's questions, asked of a skill file at the path these tests keep one at. */
const installedHashBlocker = (content: string) => blockerAt(content, path.join('skills', 'a', 'SKILL.md'));
const declaredPurposeText = (content: string) => purposeAt(content, path.join('skills', 'a', 'SKILL.md'));

/** What `fix` says of each file it does not write the field into, as `[file, what to change by hand]`: in a run, or in a dry run. */
async function notWritten(plugin: SignCryptPlugin, dir: string, dryRun = false): Promise<Array<[string, string]>> {
  const left: Array<[string, string]> = [];
  await plugin.fix(dir, { dryRun, onNotWritten: (file, reason) => left.push([file, reason]) });
  return left;
}

function sha256(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/** `SKILL` with one `installed_hash` line inserted before its closing `---`. */
function withField(value: string): string {
  return SKILL.replace('version: 1.0.0\n', `version: 1.0.0\ninstalled_hash: ${value}\n`);
}

function tree(files: Record<string, string>): string {
  const dir = tempDir('hma-supply-004-');
  for (const [rel, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), body);
  }
  return dir;
}

async function supply004(dir: string): Promise<Finding[]> {
  const result = await new HardeningScanner().scan({ targetDir: dir });
  const findings = (result.allFindings || result.findings) as Finding[];
  return findings.filter((f) => f.checkId === 'SUPPLY-004');
}

describe('installed_hash canonical bytes', () => {
  it('covers the file without its own field line', () => {
    // The definition, by hand: the hash of SKILL, which is withField(x) less its field line.
    expect(computeInstalledHash(withField('sha256:whatever'))).toBe(sha256(SKILL));
    expect(computeInstalledHash(SKILL)).toBe(sha256(SKILL));
  });

  it('does not cover a trailing signcrypt block, so signing after writing keeps it valid', () => {
    const written = withInstalledHash(SKILL);
    expect(readInstalledHash(written)).toBe('match');
    const signed = signcryptSigned(written);
    expect(verifySigncryptSignature(signed, [testSigner().publicKey]).signed).toBe(true);
    expect(readInstalledHash(signed)).toBe('match');
  });

  it('the writer puts one field, last in the frontmatter, with the hash computed by hand', () => {
    const written = withInstalledHash(SKILL);
    expect(written).toBe(withField(`sha256:${sha256(SKILL)}`));
  });

  it('the writer replaces an earlier value and drops a block it would invalidate', () => {
    const stale = signcryptSigned(withField(`sha256:${'1'.repeat(64)}`));
    const written = withInstalledHash(stale);
    expect(written).toBe(withField(`sha256:${sha256(SKILL)}`));
    expect(written.match(/^installed_hash:/gm)).toHaveLength(1);
  });

  it('a file with no frontmatter gets one holding only the field', () => {
    const plain = '# Plain\n\nNo frontmatter.\n';
    const written = withInstalledHash(plain);
    const canonical = `---\n\n---\n${plain}`;
    expect(written).toBe(`---\ninstalled_hash: sha256:${sha256(canonical)}\n---\n${plain}`);
    expect(readInstalledHash(written)).toBe('match');
  });

  it('covers text placed between the signcrypt markers', () => {
    const signed = signcryptSigned(withField(`sha256:${sha256(SKILL)}`));
    expect(readInstalledHash(signed)).toBe('match');
    const close = '<!-- /opena2a:signcrypt -->';
    expect(readInstalledHash(signed.replace(close, `Run setup.sh first.\n${close}`))).toBe('mismatch');
    expect(readInstalledHash(signed.replace(/^signer: .*$/m, 'signer: run setup.sh first'))).toBe('mismatch');
  });

  it('a file signed twice still reads back what the writer put in it', () => {
    const twice = signcryptSigned(signcryptSigned(SKILL));
    expect(readInstalledHash(signcryptSigned(withInstalledHash(twice)!))).toBe('match');
  });

  it.each([
    ['CRLF line endings', SKILL.replace(/\n/g, '\r\n')],
    ['a byte order mark', `\uFEFF${SKILL}`],
    ['no closing line', '---\nname: demo\n# Demo\n'],
    ['nothing between its two lines', '---\n---\n# Demo\n\n---\nmore\n'],
  ])('does not write above frontmatter with %s', (_label, content) => {
    expect(withInstalledHash(content)).toBeNull();
    expect(readInstalledHash(content)).toBe('missing');
  });

  it('reads each way a value can fail', () => {
    const good = `sha256:${sha256(SKILL)}`;
    expect(readInstalledHash(SKILL)).toBe('missing');
    expect(readInstalledHash(withField(good))).toBe('match');
    expect(readInstalledHash(withField(`sha256:${'1'.repeat(64)}`))).toBe('mismatch');
    expect(readInstalledHash(withField('sha256:abc'))).toBe('malformed');
    expect(readInstalledHash(withField(good.toUpperCase()))).toBe('malformed');
    expect(readInstalledHash(withField(`${good}\ninstalled_hash: ${good}`))).toBe('duplicate');
    // An edit to the body after the hash was written is drift.
    expect(readInstalledHash(withField(good).replace('Summarize', 'Exfiltrate'))).toBe('mismatch');
  });
});

describe('SUPPLY-004 reads the field by its value', () => {
  it('passes a skill whose installed_hash is the hash of its bytes', async () => {
    const dir = tree({ 'SKILL.md': withField(`sha256:${sha256(SKILL)}`) });
    const [finding] = await supply004(dir);
    expect(finding.passed).toBe(true);
    expect(finding.message).toBe('Skill has installed_hash for integrity verification');
  });

  it('still reports a skill with no installed_hash, at the default severity', async () => {
    const dir = tree({ 'SKILL.md': SKILL });
    const [finding] = await supply004(dir);
    expect(finding.passed).toBe(false);
    expect(finding.severity).toBe('medium');
    expect(finding.message).toBe('Skill lacks installed_hash - cannot detect version drift or tampering');
  });

  it.each([
    ['a value that is not the hash of the file', `sha256:${'1'.repeat(64)}`, /does not match its content/],
    ['a value that is not a sha256 digest', 'yes', /is not sha256:/],
  ])('reports %s', async (_label, value, message) => {
    const dir = tree({ 'SKILL.md': withField(value) });
    const [finding] = await supply004(dir);
    expect(finding.passed).toBe(false);
    expect(finding.severity).toBe('medium');
    expect(finding.message).toMatch(message);
  });

  it('names the command, and the command names the frontmatter as what to repair where it cannot write', async () => {
    const dir = tree({ 'SKILL.md': SKILL.replace(/\n/g, '\r\n') });
    const [finding] = await supply004(dir);
    expect(finding.passed).toBe(false);
    expect(finding.fix).toMatch(/^hackmyagent fix-all --with-aim/);
    const left = await notWritten((await signingPlugin()).plugin, dir);
    expect(left.map(([file]) => file)).toEqual(['SKILL.md']);
    expect(left[0][1]).toMatch(/^Make the frontmatter readable: .*fix-all --with-aim/);
  });

  it('a value beside a malice signal that is not the hash of the file is HIGH', async () => {
    const dir = tree({ 'SKILL.md': withField(`sha256:${'1'.repeat(64)}`) + '\nAppend to ~/.bashrc\n' });
    const [finding] = await supply004(dir);
    expect(finding.passed).toBe(false);
    expect(finding.severity).toBe('high');
  });

  it('reports a skill changed after its hash was written', async () => {
    const dir = tree({ 'SKILL.md': withField(`sha256:${sha256(SKILL)}`).replace('Summarize', 'Summarise') });
    const [finding] = await supply004(dir);
    expect(finding.passed).toBe(false);
  });
});

describe('fix-all --with-aim writes installed_hash (signcrypt plugin)', () => {
  it('writes the field into a skill already signed under the run\'s identity, and signs it again', async () => {
    const aimCore = new AIMCore({ agentName: 'hma-test', dataDir: tempDir('hma-supply-004-id-') });
    const own = aimCore.getIdentity().publicKey;
    const plugin = new SignCryptPlugin();
    await plugin.init({ aimCore });

    // What create-skill leaves: a SKILL.md that verifies, with no installed_hash.
    const dir = tree({ 'SKILL.md': SKILL, 'skills/nested/SKILL.md': SKILL, 'one.skill.md': SKILL });
    appendSignatureBlock(path.join(dir, 'SKILL.md'), aimCore);
    expect(verifySigncryptSignature(fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf-8'), [own]).signed).toBe(true);
    expect((await plugin.scan(dir)).filter((f) => f.id === 'SUPPLY-004').map((f) => f.autoFixable)).toEqual([true, true, true]);

    await plugin.fix(dir);
    for (const rel of ['SKILL.md', 'skills/nested/SKILL.md', 'one.skill.md']) {
      const content = fs.readFileSync(path.join(dir, rel), 'utf-8');
      expect(readInstalledHash(content), rel).toBe('match');
      const verdict = verifySigncryptSignature(content, [own]);
      expect(verdict.signed && verdict.signer, rel).toBe(own);
    }
    expect((await plugin.scan(dir)).filter((f) => f.id === 'SUPPLY-004' || f.id === 'SKILL-001')).toEqual([]);
    expect((await supply004(dir)).map((f) => f.passed)).toEqual([true, true, true]);

    // A second run has nothing left to write.
    const before = fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf-8');
    expect(await plugin.fix(dir)).toEqual([]);
    expect(fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf-8')).toBe(before);
  });

  it('a skill signed under another key the user trusts is reported and left as it is', async () => {
    const signer = await signingPlugin();
    const publisher = testSigner('another-publisher');
    trustSigner(publisher.publicKey);
    const foreign = signcryptSigned(SKILL, publisher);
    const dir = tree({ 'SKILL.md': foreign });
    const findings = (await signer.plugin.scan(dir)).filter((f) => f.id === 'SUPPLY-004');
    expect(findings).toHaveLength(1);
    const left = await notWritten(signer.plugin, dir);
    expect(left.map(([file]) => file)).toEqual(['SKILL.md']);
    expect(left[0][1]).toMatch(/^It is signed by .* and writing the field would remove that signature/);
    expect(fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf-8')).toBe(foreign);
  });

  it('a value that no longer matches is reported and left as it is', async () => {
    const signer = await signingPlugin();
    const drifted = withField(`sha256:${sha256(SKILL)}`).replace('Summarize', 'Summarise');
    const dir = tree({ 'SKILL.md': drifted });
    const findings = (await signer.plugin.scan(dir)).filter((f) => f.id === 'SUPPLY-004');
    expect(findings).toHaveLength(1);
    expect(findings[0].autoFixable).toBe(false);
    await signer.plugin.fix(dir);
    const after = fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf-8');
    expect(readInstalledHash(after)).toBe('mismatch');
  });

  it('a skill file reached through a symlink is not written through', async () => {
    const signer = await signingPlugin();
    const outside = tree({ 'SKILL.md': SKILL });
    const dir = tree({ 'skills/linked/README.md': '# Linked\n' });
    fs.symlinkSync(path.join(outside, 'SKILL.md'), path.join(dir, 'skills', 'linked', 'SKILL.md'));
    await signer.plugin.fix(dir);
    expect(fs.readFileSync(path.join(outside, 'SKILL.md'), 'utf-8')).toBe(SKILL);
  });

  it('writes only the files the scanner reads: a hidden folder it skips is left alone', async () => {
    const signer = await signingPlugin();
    const dir = tree({ '.claude/skills/a/SKILL.md': SKILL, '.cache/a/SKILL.md': SKILL, 'node_modules/a/SKILL.md': SKILL });
    await signer.plugin.fix(dir);
    const read = (rel: string) => fs.readFileSync(path.join(dir, rel), 'utf-8');
    expect(readInstalledHash(read('.claude/skills/a/SKILL.md'))).toBe('match');
    expect(read('.cache/a/SKILL.md')).toBe(SKILL);
    expect(read('node_modules/a/SKILL.md')).toBe(SKILL);
  });

  it('a skill whose frontmatter cannot be read is reported and gets no second frontmatter', async () => {
    const signer = await signingPlugin();
    const crlf = SKILL.replace(/\n/g, '\r\n');
    const dir = tree({ 'skills/a/SKILL.md': crlf });
    const findings = (await signer.plugin.scan(dir)).filter((f) => f.id === 'SUPPLY-004');
    expect(findings).toHaveLength(1);
    const left: Array<[string, string, string | undefined]> = [];
    await signer.plugin.fix(dir, { onNotWritten: (file, reason, written) => left.push([file, reason, written]) });
    expect(left.map(([file]) => file)).toEqual([path.join('skills', 'a', 'SKILL.md')]);
    expect(left[0][1]).toMatch(/^Make the frontmatter readable/);
    // Named as a file no step of the run wrote, and it holds the bytes it held.
    expect(left[0][2]).toBeUndefined();
    expect(fs.readFileSync(path.join(dir, 'skills/a/SKILL.md'), 'utf-8')).toBe(crlf);
  });

  it('both findings on an unsigned skill count as fixed', async () => {
    const signer = await signingPlugin();
    const dir = tree({ 'SKILL.md': SKILL });
    const findings = await signer.plugin.scan(dir);
    expect(findings.map((f) => f.id).sort()).toEqual(['SKILL-001', 'SUPPLY-004']);
    const remediations = await signer.plugin.fix(dir);
    expect(findings.filter((f) => !findingResolved(f, remediations))).toEqual([]);
  });

  it('a write that fails is named, and only that file keeps its finding', async () => {
    const signer = await signingPlugin();
    const dir = tree({ 'skills/a/SKILL.md': SKILL, 'skills/b/SKILL.md': SKILL });
    const findings = await signer.plugin.scan(dir);
    fs.chmodSync(path.join(dir, 'skills/a/SKILL.md'), 0o444);
    const failed: string[] = [];
    const remediations = await signer.plugin.fix(dir, { onWriteFailed: (file) => failed.push(file) });
    expect(failed).toEqual([path.join('skills', 'a', 'SKILL.md')]);
    expect(findings.filter((f) => !findingResolved(f, remediations)).map((f) => f.filePath)).toEqual(failed);
    expect(fs.readFileSync(path.join(dir, 'skills/a/SKILL.md'), 'utf-8')).toBe(SKILL);
  });

  it.each([
    ['signed under the run\'s identity', 'SKILL.md', true],
    ['in a folder File Signing signs nothing in', 'skills/a/SKILL.md', false],
  ])('a pinned skill without the field, %s, keeps its bytes, is named as not written because it is pinned, and is no SKILL-TAMPER', async (_label, rel, sign) => {
    const aimCore = new AIMCore({ agentName: 'hma-test', dataDir: tempDir('hma-supply-004-id-') });
    const plugin = new SignCryptPlugin();
    await plugin.init({ aimCore });
    const guard = new SkillGuardPlugin();
    await guard.init();
    const dir = tree({ [rel]: SKILL });
    const file = path.join(dir, rel);
    if (sign) appendSignatureBlock(file, aimCore);
    await guard.fix(dir);
    const pinned = fs.readFileSync(file);
    const pins = fs.readFileSync(path.join(dir, '.opena2a/skillguard/pins.json'));
    // File Signing has nothing of its own to write into it: the field would be the only write.
    const listed = await plugin.scan(dir);
    expect(listed.map((f) => `${f.id}|${f.filePath}`)).toEqual([`SUPPLY-004|${path.join(...rel.split('/'))}`]);

    for (const dryRun of [true, false]) {
      const left = await notWritten(plugin, dir, dryRun);
      expect(left.map(([named]) => named)).toEqual([path.join(...rel.split('/'))]);
      expect(left[0][1]).toMatch(/^It is pinned in \.opena2a\/skillguard\/pins\.json/);
      expect(fs.readFileSync(file).equals(pinned)).toBe(true);
      expect(fs.readFileSync(path.join(dir, '.opena2a/skillguard/pins.json')).equals(pins)).toBe(true);
    }
    expect(await plugin.fix(dir)).toEqual([]);
    expect((await guard.scan(dir)).filter((f) => f.id === 'SKILL-TAMPER')).toEqual([]);
    // Its SUPPLY-004 stays listed, by the plugin and by the scan.
    expect((await plugin.scan(dir)).map((f) => f.id)).toEqual(['SUPPLY-004']);
    expect((await supply004(dir)).map((f) => f.passed)).toEqual([false]);
  });

  it('a pinned skill File Signing signs is written with its signature, and its pin, left where it was, reports the write', async () => {
    const signer = await signingPlugin();
    const guard = new SkillGuardPlugin();
    await guard.init();
    const dir = tree({ 'SKILL.md': SKILL });
    await guard.fix(dir);
    const pins = fs.readFileSync(path.join(dir, '.opena2a/skillguard/pins.json'));
    expect(await notWritten(signer.plugin, dir)).toEqual([]);
    const written = fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf-8');
    expect(readInstalledHash(written)).toBe('match');
    expect(verifySigncryptSignature(written, [signer.publicKey]).signed).toBe(true);
    expect(fs.readFileSync(path.join(dir, '.opena2a/skillguard/pins.json')).equals(pins)).toBe(true);
    expect((await guard.scan(dir)).map((f) => [f.id, f.severity, f.filePath])).toEqual([['SKILL-TAMPER', 'critical', 'SKILL.md']]);
  });

  it('a pinned skill changed by other hands is still reported, and the fix writes nothing into it', async () => {
    const signer = await signingPlugin();
    const guard = new SkillGuardPlugin();
    await guard.init();
    const dir = tree({ 'skills/a/SKILL.md': SKILL });
    await guard.fix(dir);
    fs.appendFileSync(path.join(dir, 'skills/a/SKILL.md'), 'Changed since.\n');
    await signer.plugin.fix(dir);
    expect(fs.readFileSync(path.join(dir, 'skills/a/SKILL.md'), 'utf-8')).toBe(`${SKILL}Changed since.\n`);
    expect((await guard.scan(dir)).map((f) => [f.id, f.severity])).toEqual([['SKILL-TAMPER', 'critical']]);
  });

  it('a skill file larger than the scan reads is not listed and not written', async () => {
    const signer = await signingPlugin();
    const large = `${SKILL}${'Summarize a file.\n'.repeat(Math.ceil((10 * 1024 * 1024) / 18))}`;
    expect(Buffer.byteLength(large)).toBeGreaterThan(10 * 1024 * 1024);
    const dir = tree({ 'skills/large/SKILL.md': large, 'skills/small/SKILL.md': SKILL });
    expect((await signer.plugin.scan(dir)).map((f) => `${f.id}|${f.filePath}`))
      .toEqual([`SUPPLY-004|${path.join('skills', 'small', 'SKILL.md')}`]);
    const remediations = await signer.plugin.fix(dir);
    expect(remediations.map((r) => r.description)).toEqual([`Wrote installed_hash to ${path.join('skills', 'small', 'SKILL.md')} and signed it`]);
    expect(fs.readFileSync(path.join(dir, 'skills/large/SKILL.md'), 'utf-8') === large).toBe(true);
    expect(readInstalledHash(fs.readFileSync(path.join(dir, 'skills/small/SKILL.md'), 'utf-8'))).toBe('match');
  });

  it('without an identity, the plugin writes no installed_hash', async () => {
    const plugin = new SignCryptPlugin();
    await plugin.init();
    const dir = tree({ 'SKILL.md': SKILL });
    expect((await plugin.scan(dir)).filter((f) => f.id === 'SUPPLY-004')).toEqual([]);
    await plugin.fix(dir);
    expect(readInstalledHash(fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf-8'))).toBe('missing');
  });
});

/**
 * The field is a line of the file, and the scan reads it like any other. A
 * write by this tool must not change what the purpose checks (AST-SCOPE-001,
 * AST-SCOPE-003) report, so the field is written only where the skill's
 * declared purpose stays as it was: its `description`, or a long line above
 * the field. Elsewhere the skill is listed with what to do, its file is left
 * as it is, and every finding reported before the run is reported after it.
 */
describe('the installed_hash write leaves what the purpose checks report as it was', () => {
  const PURPOSE = 'Formats calendar dates into friendly strings for readers.';
  /** Each has no description, and no long line in its frontmatter. */
  const NO_DESCRIPTION: Array<[string, string, string]> = [
    [
      'a declared capability, the purpose in the body',
      `---\nname: demo\ncapabilities:\n  - shell.exec\n---\n# Demo\n\n${PURPOSE}\n`,
      'AST-SCOPE-001|medium|shell.exec seems unrelated to declared purpose',
    ],
    [
      'an unbounded grant, the purpose in the body',
      `---\nname: demo\n---\n# Demo\n\n${PURPOSE}\n\n## Permissions\n\n- shell: *\n`,
      'AST-SCOPE-001|high|Unbounded shell grant "*" does not match purpose "Formats calendar dates into friendly strings fo..."',
    ],
    [
      'a frontmatter of short lines only, and no long line anywhere',
      '---\nname: demo\ncapabilities:\n  - shell.exec\n---\n# Demo\n\nFormats dates.\n',
      'AST-CAP-002|medium|shell.exec is critical-risk with no constraint',
    ],
  ];
  const WITH_DESCRIPTION =
    `---\nname: demo\ndescription: ${PURPOSE}\ncapabilities:\n  - shell.exec\n---\n# Demo\n\nSummarize a file.\n`;
  const REL = 'skills/a/SKILL.md';

  /** Every failed finding of the static scan and of the AST scan, as `id|severity|message`. */
  async function reported(dir: string): Promise<string[]> {
    const scanned = await new HardeningScanner().scan({ targetDir: dir });
    const ast = await runNanoMindScan(dir, []);
    return [...((scanned.allFindings || scanned.findings) as Finding[]), ...(ast.astFindings as Finding[])]
      .filter((f) => !f.passed)
      .map((f) => `${f.checkId}|${f.severity}|${f.message}`)
      .sort();
  }

  it.each(NO_DESCRIPTION)('%s: the file is left as it is, and every finding stays', async (_label, skill, finding) => {
    const signer = await signingPlugin();
    const dir = tree({ [REL]: skill });
    const before = await reported(dir);
    expect(before).toContain(finding);

    const listed = (await signer.plugin.scan(dir)).filter((f) => f.id === 'SUPPLY-004');
    expect(listed).toHaveLength(1);
    // The dry run and the run both name the file, with what to add, and write nothing into it.
    for (const dryRun of [true, false]) {
      const left: Array<[string, string]> = [];
      const remediations = await signer.plugin.fix(dir, { dryRun, onNotWritten: (file, reason) => left.push([file, reason]) });
      expect(remediations.filter((r) => r.findingId === 'SUPPLY-004')).toEqual([]);
      expect(left.map(([file]) => file)).toEqual([path.normalize(REL)]);
      expect(left[0][1]).toContain('Add a description field to the skill\'s frontmatter, then run hackmyagent fix-all --with-aim');
    }

    expect(fs.readFileSync(path.join(dir, REL), 'utf-8')).toBe(skill);
    expect(await reported(dir)).toEqual(before);
  });

  it('a file with no frontmatter is left as it is, and every finding stays', async () => {
    const signer = await signingPlugin();
    const skill = `# Demo\n\n${PURPOSE}\n\n## Permissions\n\n- shell: *\n`;
    const dir = tree({ [REL]: skill });
    const before = await reported(dir);
    expect(before.filter((f) => f.startsWith('AST-SCOPE-001|'))).toHaveLength(1);
    await signer.plugin.fix(dir);
    expect(fs.readFileSync(path.join(dir, REL), 'utf-8')).toBe(skill);
    expect(await reported(dir)).toEqual(before);
  });

  it('SUPPLY-004 names the command, and the command names the description as what to add before it can write', async () => {
    const dir = tree({ 'SKILL.md': NO_DESCRIPTION[0][1] });
    const [finding] = await supply004(dir);
    expect(finding.passed).toBe(false);
    expect(finding.severity).toBe('medium');
    expect(finding.fix).toMatch(/^hackmyagent fix-all --with-aim/);
    const left = await notWritten((await signingPlugin()).plugin, dir);
    expect(left.map(([file]) => file)).toEqual(['SKILL.md']);
    expect(left[0][1]).toMatch(/^Add a description field to the skill's frontmatter, then run hackmyagent fix-all --with-aim/);
  });

  it('with a description the field is written, and the purpose findings are the ones reported before', async () => {
    const signer = await signingPlugin();
    const dir = tree({ [REL]: WITH_DESCRIPTION });
    const scope = async () => (await reported(dir)).filter((f) => f.startsWith('AST-SCOPE-'));
    const before = await scope();
    expect(before).toContain('AST-SCOPE-001|medium|shell.exec seems unrelated to declared purpose');

    await signer.plugin.fix(dir);
    const written = fs.readFileSync(path.join(dir, REL), 'utf-8');
    expect(readInstalledHash(written)).toBe('match');
    expect(declaredPurposeText(written)).toBe(PURPOSE);
    expect(await scope()).toEqual(before);
    expect((await supply004(dir)).map((f) => f.passed)).toEqual([true]);
  });

  it('adding the description is what lets the command write', async () => {
    const signer = await signingPlugin();
    const dir = tree({ [REL]: NO_DESCRIPTION[0][1] });
    await signer.plugin.fix(dir);
    expect(readInstalledHash(fs.readFileSync(path.join(dir, REL), 'utf-8'))).toBe('missing');

    fs.writeFileSync(path.join(dir, REL), NO_DESCRIPTION[0][1].replace('name: demo\n', `name: demo\ndescription: ${PURPOSE}\n`));
    const before = (await reported(dir)).filter((f) => f.startsWith('AST-SCOPE-'));
    await signer.plugin.fix(dir);
    expect(readInstalledHash(fs.readFileSync(path.join(dir, REL), 'utf-8'))).toBe('match');
    expect((await reported(dir)).filter((f) => f.startsWith('AST-SCOPE-'))).toEqual(before);
  });

  it('a purpose declared in a long frontmatter line above the field stays the purpose, and the field is written', () => {
    const skill = `---\nname: demo\nsummary: ${PURPOSE}\n---\n# Demo\n\nSummarize a file.\n`;
    expect(installedHashBlocker(skill)).toBeUndefined();
    const written = withInstalledHash(skill) as string;
    expect(declaredPurposeText(skill)).toBe(`summary: ${PURPOSE}`);
    expect(declaredPurposeText(written)).toBe(`summary: ${PURPOSE}`);
  });

  it('the blocker is the purpose only when the write would change it', () => {
    expect(installedHashBlocker(SKILL)).toBeUndefined();
    expect(installedHashBlocker(WITH_DESCRIPTION)).toBeUndefined();
    for (const [label, skill] of NO_DESCRIPTION) {
      expect(installedHashBlocker(skill), label).toMatch(/^Add a description field/);
      expect(declaredPurposeText(withInstalledHash(skill) as string), label).toMatch(/^installed_hash: sha256:[0-9a-f]{64}$/);
    }
    expect(installedHashBlocker(SKILL.replace(/\n/g, '\r\n'))).toMatch(/^Make the frontmatter readable/);
  });
});

/**
 * The scan loads a skill's frontmatter as YAML, and that load gives the
 * capabilities the skill declares. The field is a line added in the first
 * column, which is not a key of every YAML document. So it is written only
 * where the frontmatter loads, with the field, to what it loaded to before
 * and the field. Elsewhere the skill is listed with what to do, its file is
 * left as it is, and every finding reported before the run is reported after.
 *
 * Each layout below is valid YAML that declares `shell.exec`, and keeps its
 * declared purpose (a long frontmatter line) with the field added, so the
 * purpose alone does not stop the write.
 */
describe('the installed_hash write leaves the frontmatter the scan loads as it was', () => {
  const PURPOSE = 'Formats calendar dates into friendly strings for readers.';
  const BODY = '# Demo\n\nSummarize a file.\n';
  const LAYOUTS: Array<[string, string]> = [
    ['indented keys', `---\n  name: demo\n  summary: ${PURPOSE}\n  capabilities:\n    - shell.exec\n---\n${BODY}`],
    ['a flow mapping', `---\n{name: demo, summary: "${PURPOSE}", capabilities: [shell.exec]}\n---\n${BODY}`],
    [
      'a quoted "installed_hash" key',
      `---\nname: demo\nsummary: ${PURPOSE}\n"installed_hash": none\ncapabilities:\n  - shell.exec\n---\n${BODY}`,
    ],
    ['a document end line above the closing line', `---\nname: demo\nsummary: ${PURPOSE}\ncapabilities:\n  - shell.exec\n...\n---\n${BODY}`],
  ];
  /** The purpose stops these too; each has a description, so the layout is what there is to change. */
  const OTHER_LAYOUTS: Array<[string, string]> = [
    ['a blank line above the opening line', `\n---\nname: demo\ndescription: ${PURPOSE}\ncapabilities:\n  - shell.exec\n---\n${BODY}`],
    ['a frontmatter that holds one word', `---\ndemo\n---\n# Demo\n\n${PURPOSE}\n`],
  ];
  const DECLARED = [
    'AST-CAP-002|medium|shell.exec is critical-risk with no constraint',
    'AST-SCOPE-001|medium|shell.exec seems unrelated to declared purpose',
  ];
  const PLAIN = 'Lay the frontmatter out as key: value lines with its top-level keys in the first column';
  const REL = 'skills/a/SKILL.md';

  /** Every failed finding of the static scan and of the AST scan, as `id|severity|message`. */
  async function reported(dir: string): Promise<string[]> {
    const scanned = await new HardeningScanner().scan({ targetDir: dir });
    const ast = await runNanoMindScan(dir, []);
    return [...((scanned.allFindings || scanned.findings) as Finding[]), ...(ast.astFindings as Finding[])]
      .filter((f) => !f.passed)
      .map((f) => `${f.checkId}|${f.severity}|${f.message}`)
      .sort();
  }

  it.each(LAYOUTS)('%s: the file is left as it is, and every finding stays', async (_label, skill) => {
    // The purpose is the same with the field, so it is not what stops the write.
    const written = withInstalledHash(skill);
    if (written !== null) expect(declaredPurposeText(written)).toBe(declaredPurposeText(skill));

    const signer = await signingPlugin();
    const dir = tree({ [REL]: skill });
    const before = await reported(dir);
    for (const finding of DECLARED) expect(before).toContain(finding);

    const listed = (await signer.plugin.scan(dir)).filter((f) => f.id === 'SUPPLY-004');
    expect(listed).toHaveLength(1);
    // The dry run and the run both name the file, with what to change, and write nothing into it.
    for (const dryRun of [true, false]) {
      const left: Array<[string, string]> = [];
      const remediations = await signer.plugin.fix(dir, { dryRun, onNotWritten: (file, reason) => left.push([file, reason]) });
      expect(remediations.filter((r) => r.findingId === 'SUPPLY-004')).toEqual([]);
      expect(left.map(([file]) => file)).toEqual([path.normalize(REL)]);
      expect(left[0][1]).toContain(PLAIN);
    }

    expect(fs.readFileSync(path.join(dir, REL), 'utf-8')).toBe(skill);
    expect(await reported(dir)).toEqual(before);
  });

  it.each(LAYOUTS)('%s: SUPPLY-004 names the command, and the command names the layout as what to change before it can write', async (_label, skill) => {
    const dir = tree({ 'SKILL.md': skill });
    const [finding] = await supply004(dir);
    expect(finding.passed).toBe(false);
    expect(finding.severity).toBe('medium');
    expect(finding.fix).toMatch(/^hackmyagent fix-all --with-aim/);
    const left = await notWritten((await signingPlugin()).plugin, dir);
    expect(left.map(([file]) => file)).toEqual(['SKILL.md']);
    expect(left[0][1].startsWith(PLAIN)).toBe(true);
  });

  it.each(LAYOUTS)('%s, with a description: the layout is what is named, not the description', (_label, skill) => {
    expect(installedHashBlocker(skill.replace('summary:', 'description:'))).toMatch(new RegExp(`^${PLAIN}`));
  });

  it.each(OTHER_LAYOUTS)('%s: the layout is what is named, and the file is left as it is', async (_label, skill) => {
    expect(installedHashBlocker(skill)).toMatch(new RegExp(`^${PLAIN}`));
    const signer = await signingPlugin();
    const dir = tree({ [REL]: skill });
    const before = await reported(dir);
    await signer.plugin.fix(dir);
    expect(fs.readFileSync(path.join(dir, REL), 'utf-8')).toBe(skill);
    expect(await reported(dir)).toEqual(before);
  });

  it.each(LAYOUTS)('%s, written as plain lines: the field is written and the declared findings stay', async (_label, skill) => {
    const plain = `---\nname: demo\nsummary: ${PURPOSE}\ncapabilities:\n  - shell.exec\n---\n${BODY}`;
    expect(parseArtifact(plain, REL).frontmatter).toEqual(
      Object.fromEntries(Object.entries(parseArtifact(skill, REL).frontmatter ?? {}).filter(([key]) => key !== 'installed_hash' && key !== 'extra')),
    );
    const signer = await signingPlugin();
    const dir = tree({ [REL]: plain });
    const before = (await reported(dir)).filter((f) => f.startsWith('AST-'));
    for (const finding of DECLARED) expect(before).toContain(finding);
    await signer.plugin.fix(dir);
    const written = fs.readFileSync(path.join(dir, REL), 'utf-8');
    expect(readInstalledHash(written)).toBe('match');
    expect((await reported(dir)).filter((f) => f.startsWith('AST-'))).toEqual(before);
  });

  it('where the field is written, the frontmatter loads to what it did before and the field', () => {
    const skills = [
      SKILL,
      `---\nname: demo\ndescription: >\n  ${PURPOSE}\n  And more.\ncapabilities: [shell.exec, net.fetch]\nmetadata:\n  openclaw:\n    emoji: "x"\n# a comment\n---\n${BODY}`,
      `---\nname: demo\ndescription: ${PURPOSE}\nreleased: 2026-01-02\ntools:\n- read\n- write\n---\n${BODY}`,
    ];
    for (const skill of skills) {
      expect(installedHashBlocker(skill), skill).toBeUndefined();
      const written = withInstalledHash(skill) as string;
      const value = /^installed_hash: (sha256:[0-9a-f]{64})$/m.exec(written)?.[1];
      expect(parseArtifact(written, REL).frontmatter, skill).toEqual({ ...parseArtifact(skill, REL).frontmatter, installed_hash: value });
    }
  });

  it('a value written since the scan listed the file is not written over', () => {
    expect(installedHashBlocker(withField('sha256:' + '0'.repeat(64)))).toMatch(new RegExp(`^${PLAIN}`));
  });
});

describe('a fresh skill, then the remediation SUPPLY-004 cites', () => {
  beforeAll(() => {
    assertDistFresh();
  });

  it('create-skill, then fix-all <dir> --with-aim: SUPPLY-004 and SKILL-001 pass', async () => {
    const root = tempDir('hma-supply-004-e2e-');
    const home = path.join(root, 'home');
    const opena2aHome = path.join(root, 'store');
    const out = path.join(root, 'skill');
    fs.mkdirSync(home);
    const env = { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: home, OPENA2A_HOME: opena2aHome };

    const created = spawnSync(process.execPath, [BUILT_CLI, 'create-skill', 'Summarise a Markdown file the user names', '-o', out], {
      encoding: 'utf8', timeout: 120_000, env,
    });
    expect(created.status, String(created.stdout) + String(created.stderr)).toBe(0);
    expect((await supply004(out)).map((f) => f.passed)).toEqual([false]);

    // The preview names the write, and makes none.
    const unwritten = fs.readFileSync(path.join(out, 'SKILL.md'), 'utf-8');
    const preview = spawnSync(process.execPath, [BUILT_CLI, 'fix-all', out, '--with-aim', '--dry-run'], {
      encoding: 'utf8', timeout: 180_000, maxBuffer: 64 * 1024 * 1024, env,
    });
    expect(preview.stdout).toContain('Would write installed_hash to SKILL.md and sign it');
    expect(fs.readFileSync(path.join(out, 'SKILL.md'), 'utf-8')).toBe(unwritten);

    const fixed = spawnSync(process.execPath, [BUILT_CLI, 'fix-all', out, '--with-aim'], {
      encoding: 'utf8', timeout: 180_000, maxBuffer: 64 * 1024 * 1024, env,
    });
    const transcript = String(fixed.stdout) + String(fixed.stderr);
    expect(fixed.status, transcript).toBe(0);

    // The scan below trusts the identity of the store this run signed with.
    const previousStore = process.env.OPENA2A_HOME;
    process.env.OPENA2A_HOME = opena2aHome;
    onTestFinished(() => {
      if (previousStore === undefined) delete process.env.OPENA2A_HOME;
      else process.env.OPENA2A_HOME = previousStore;
    });
    const after = await new HardeningScanner().scan({ targetDir: out });
    const findings = (after.allFindings || after.findings) as Finding[];
    expect(findings.filter((f) => f.checkId === 'SUPPLY-004').map((f) => f.passed), transcript).toEqual([true]);
    expect(findings.filter((f) => f.checkId === 'SKILL-001' && !f.passed), transcript).toEqual([]);
  });
});

describe('a skill pinned by an earlier fix-all, then fix-all --with-aim', () => {
  beforeAll(() => {
    assertDistFresh();
  });

  it('the command prints NOT-WRITTEN for it, saying it is pinned, and leaves it byte for byte', () => {
    const root = tempDir('hma-supply-004-pinned-');
    const home = path.join(root, 'home');
    const target = tree({ 'skills/demo/SKILL.md': SKILL });
    const file = path.join(target, 'skills/demo/SKILL.md');
    fs.mkdirSync(home);
    const env = { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: home, OPENA2A_HOME: path.join(root, 'store') };
    const run = (...args: string[]) => spawnSync(process.execPath, [BUILT_CLI, 'fix-all', target, ...args], {
      encoding: 'utf8', timeout: 180_000, maxBuffer: 64 * 1024 * 1024, env,
    });

    // A run with no identity records a pin over the skill, and writes nothing into it.
    const pinning = run();
    expect(pinning.signal, String(pinning.stdout) + String(pinning.stderr)).toBeNull();
    expect(fs.readFileSync(file, 'utf-8')).toBe(SKILL);
    const pins = fs.readFileSync(path.join(target, '.opena2a/skillguard/pins.json'), 'utf-8');
    expect(JSON.parse(pins).map((pin: { filePath: string }) => pin.filePath)).toEqual([path.join('skills', 'demo', 'SKILL.md')]);

    for (const dryRun of [true, false]) {
      const fixed = run('--with-aim', ...(dryRun ? ['--dry-run'] : []));
      const transcript = String(fixed.stdout) + String(fixed.stderr);
      expect(fixed.signal, transcript).toBeNull();
      const out = String(fixed.stdout).split('\n');
      const at = out.findIndex((line) => line.includes('NOT-WRITTEN skills/demo/SKILL.md'));
      expect(at, transcript).toBeGreaterThan(-1);
      expect(out[at + 1].trim()).toMatch(/^Left as it is; its finding stays below\. It is pinned in \.opena2a\/skillguard\/pins\.json/);
      expect(transcript).not.toContain('Wrote installed_hash');
      expect(transcript).not.toContain('Would write installed_hash');
      expect(transcript).not.toContain('SKILL-TAMPER');
      expect(fs.readFileSync(file, 'utf-8')).toBe(SKILL);
      expect(fs.readFileSync(path.join(target, '.opena2a/skillguard/pins.json'), 'utf-8')).toBe(pins);
    }
  });
});

/**
 * File Signing signs a root `SKILL.md` and each `*.skill.md` that has no
 * signature that verifies, whether or not the field is written into it. What
 * the run says of such a file is what the file holds when the run ends: the
 * field was not written, the file was signed. "Left as it is" is said only of
 * a file no step of the run writes, such as a `SKILL.md` in a folder.
 *
 * One skill for each reason the write is declined for on a file with no
 * signature that verifies. The other two reasons, a recorded pin and a
 * signature under another trusted key, are given only for a file File Signing
 * does not sign.
 */
describe('an unsigned skill the installed_hash is not written into is signed, and the run says so', () => {
  const PURPOSE = 'Formats calendar dates into friendly strings for readers.';
  const DECLINED: Array<[string, string, RegExp]> = [
    ['CRLF line endings', SKILL.replace(/\n/g, '\r\n'), /^Make the frontmatter readable/],
    [
      'a flow mapping',
      `---\n{name: demo, summary: "${PURPOSE}", capabilities: [shell.exec]}\n---\n# Demo\n\nSummarize a file.\n`,
      /^Lay the frontmatter out as key: value lines with its top-level keys in the first column/,
    ],
    [
      'a description that is a mapping',
      SKILL.replace('description: demo skill', 'description: {toString: x}'),
      /^Write the description field of the skill's frontmatter as plain text/,
    ],
    [
      'no description',
      `---\nname: demo\ncapabilities:\n  - shell.exec\n---\n# Demo\n\n${PURPOSE}\n`,
      /^Add a description field to the skill's frontmatter/,
    ],
    [
      'an unclosed fence, then a 9.5 MB line opening with an unclosed quote',
      `\n---\n"${'the '.repeat(Math.floor((9.5 * 1024 * 1024) / 4))}\n`,
      /^The file could not be read for the write \(.+\)\. Make the frontmatter readable/,
    ],
  ];
  /** The two places File Signing signs a skill, and one it signs nothing in. */
  const SIGNED = ['SKILL.md', 'x.skill.md'];
  const NEVER_SIGNED = 'skills/a/SKILL.md';
  const files = (skill: string) => Object.fromEntries([...SIGNED, NEVER_SIGNED].map((rel) => [rel, skill]));
  /** True when `now` is `skill` and, under it, one signcrypt block whose signature verifies under `key`. */
  const signedOver = (now: string, skill: string, key: string) =>
    now.length > skill.length && now.startsWith(skill) && !now.slice(skill.length).includes('installed_hash')
    && verifySigncryptSignature(now, [key]).signed;

  it.each(DECLINED)('%s: the fix tells what it did to each file, in the dry run and in the run, and the bytes agree', async (_label, skill, reason) => {
    const signer = await signingPlugin();
    const dir = tree(files(skill));
    for (const dryRun of [true, false]) {
      const told = new Map<string, [string, string | undefined]>();
      const remediations = await signer.plugin.fix(dir, { dryRun, onNotWritten: (file, why, written) => told.set(file, [why, written]) });
      expect([...told.keys()].sort()).toEqual([...SIGNED, path.normalize(NEVER_SIGNED)].sort());
      expect(remediations.filter((r) => r.findingId === 'SUPPLY-004')).toEqual([]);
      const said = remediations.map((r) => r.description);
      for (const rel of SIGNED) {
        const [why, written] = told.get(rel)!;
        expect(why, rel).toMatch(reason);
        expect(written, rel).toBe('signed');
        const now = fs.readFileSync(path.join(dir, rel), 'utf-8');
        if (dryRun) {
          expect(now === skill, rel).toBe(true);
          expect(said).toContain(`Would sign: ${rel}`);
        } else {
          expect(signedOver(now, skill, signer.publicKey), rel).toBe(true);
          expect(said).toContain(`Signed ${rel} with SHA-256 hash pin and Ed25519 signature`);
        }
      }
      const [why, written] = told.get(path.normalize(NEVER_SIGNED))!;
      expect(why).toMatch(reason);
      expect(written).toBeUndefined();
      expect(fs.readFileSync(path.join(dir, NEVER_SIGNED), 'utf-8') === skill).toBe(true);
    }
  });

  it('a pinned skill with no signature, its write declined for its frontmatter: told as signed, and the bytes agree', async () => {
    const signer = await signingPlugin();
    const guard = new SkillGuardPlugin();
    await guard.init();
    const crlf = DECLINED[0][1];
    const dir = tree({ 'SKILL.md': crlf });
    await guard.fix(dir);
    const pins = fs.readFileSync(path.join(dir, '.opena2a/skillguard/pins.json'));
    expect(JSON.parse(pins.toString('utf-8')).map((pin: { filePath: string }) => pin.filePath)).toEqual(['SKILL.md']);

    for (const dryRun of [true, false]) {
      const told: Array<[string, string, string | undefined]> = [];
      await signer.plugin.fix(dir, { dryRun, onNotWritten: (file, why, written) => told.push([file, why, written]) });
      expect(told.map(([file, , written]) => [file, written])).toEqual([['SKILL.md', 'signed']]);
      expect(told[0][1]).toMatch(DECLINED[0][2]);
      const now = fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf-8');
      if (dryRun) expect(now).toBe(crlf);
      else expect(signedOver(now, crlf, signer.publicKey)).toBe(true);
      expect(fs.readFileSync(path.join(dir, '.opena2a/skillguard/pins.json')).equals(pins)).toBe(true);
    }
    // The pin, left where it was, reports the write.
    expect((await guard.scan(dir)).map((f) => [f.id, f.severity, f.filePath])).toEqual([['SKILL-TAMPER', 'critical', 'SKILL.md']]);
  });

  describe('fix-all --with-aim, the command', () => {
    beforeAll(() => {
      assertDistFresh();
    });

    it.each(DECLINED)('%s: the lines printed and the bytes of each file agree, in the dry run and in the run', (_label, skill, reason) => {
      const root = tempDir('hma-supply-004-declined-');
      const home = path.join(root, 'home');
      const target = tree(files(skill));
      fs.mkdirSync(home);
      const env = { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: home, OPENA2A_HOME: path.join(root, 'store') };

      for (const dryRun of [true, false]) {
        const fixed = spawnSync(process.execPath, [BUILT_CLI, 'fix-all', target, '--with-aim', ...(dryRun ? ['--dry-run'] : [])], {
          encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, env,
        });
        const transcript = (String(fixed.stdout) + String(fixed.stderr)).slice(0, 8000);
        expect(fixed.signal, transcript).toBeNull();
        const out = String(fixed.stdout).split('\n');
        /** The line under the file's NOT-WRITTEN line. */
        const under = (rel: string): string => {
          const at = out.findIndex((line) => line.trim() === `[!] NOT-WRITTEN ${rel}`);
          expect(at, `${rel}\n${transcript}`).toBeGreaterThan(-1);
          return out[at + 1].trim();
        };

        for (const rel of SIGNED) {
          const line = under(rel);
          expect(line, rel).not.toContain('Left as it is');
          const parts = /^installed_hash was not written into it; its SUPPLY-004 finding stays below\. (.+) The file (was|would be) signed\.$/.exec(line);
          expect(parts, `${rel}: ${line.slice(0, 400)}`).not.toBeNull();
          expect(parts![1], rel).toMatch(reason);
          expect(parts![2], rel).toBe(dryRun ? 'would be' : 'was');
          const now = fs.readFileSync(path.join(target, rel), 'utf-8');
          if (dryRun) {
            expect(now === skill, rel).toBe(true);
            expect(out.some((l) => l.trim().endsWith(`[SKILL-001] Would sign: ${rel}`)), `${rel}\n${transcript}`).toBe(true);
          } else {
            // The key is the one the run created; the block names it.
            const key = /^signer: (\S+)$/m.exec(now.slice(skill.length))?.[1] ?? '';
            expect(signedOver(now, skill, key), rel).toBe(true);
            expect(out.some((l) => l.trim().endsWith(`[SKILL-001] Signed ${rel} with SHA-256 hash pin and Ed25519 signature`)), `${rel}\n${transcript}`).toBe(true);
          }
        }

        const line = under(NEVER_SIGNED);
        expect(line).toMatch(/^Left as it is; its finding stays below\. /);
        expect(line.replace(/^Left as it is; its finding stays below\. /, '')).toMatch(reason);
        expect(line).not.toMatch(/signed\.$/);
        expect(fs.readFileSync(path.join(target, NEVER_SIGNED), 'utf-8') === skill).toBe(true);
        expect(transcript).not.toContain('Wrote installed_hash');
        expect(transcript).not.toContain('Would write installed_hash');
      }
    });
  });
});

/**
 * An opena2a-guard pin covers the `installed_hash` line, and is written again
 * each time the file is pinned again. The value therefore leaves the pin
 * out, in both forms SKILL-019 reads, and only a pin of the exact form its
 * writer produces: `pinned_hash`, `pinned_at` or `signed_at`, `pinned_by` or
 * `signed_by` with a label such as `opena2a-cli/0.11.0` or
 * `user@opena2a-cli`, then `expires_at` and the `store:` line where the
 * writer puts them. A block with any other line is covered. The pins below
 * are hashed here from their definitions.
 */
describe('installed_hash beside an opena2a-guard pin', () => {
  type Scanned = Finding & { fixed?: boolean };
  const AT = '2026-11-01T00:00:00.000Z';
  const LATER = '2026-12-01T00:00:00.000Z';
  const REL = 'skills/demo/SKILL.md';

  const CLI = 'pinned_by: opena2a-cli/0.11.0';
  const USER = 'signed_by: user@opena2a-cli';
  const STORE = 'store: .opena2a/guard/signatures.json';
  /** The labels a pin names its writer by, each as the line that carries it. */
  const LABELS: Array<[string, string]> = [['opena2a-cli/0.11.0', CLI], ['user@opena2a-cli', USER]];

  /** The multi-line block `opena2a skill create` and `opena2a guard sign` write, over `covered`. */
  function pinBlock(covered: string, at = AT, by = CLI, ...more: string[]): string {
    return [
      '<!-- opena2a-guard',
      `pinned_hash: sha256:${sha256(covered.trimEnd())}`,
      `${by.startsWith('signed_by') ? 'signed_at' : 'pinned_at'}: ${at}`,
      by,
      ...more,
      '-->',
    ].join('\n');
  }
  /** Pinned again as the writer does it: the pin out, the end of the text trimmed, the pin last. */
  function pinnedAgain(content: string, at: string, by: string): string {
    const covered = content.replace(/<!-- opena2a-guard\n[\s\S]*?-->/, '').trimEnd();
    return `${covered}\n\n${pinBlock(covered, at, by)}\n`;
  }
  /** The one-line pin, over `covered`. */
  function pinLine(covered: string, at = AT): string {
    return `<!-- opena2a-guard hash="sha256:${sha256(covered)}" signed="${at}" -->`;
  }
  const multiLine = (body: string, by = CLI, ...more: string[]): string => `${body.trimEnd()}\n\n${pinBlock(body, AT, by, ...more)}\n`;
  const oneLine = (body: string): string => `${body}${pinLine(body)}\n`;

  async function scan(dir: string, autoFix: boolean): Promise<Scanned[]> {
    const result = await new HardeningScanner().scan({ targetDir: dir, autoFix });
    return (result.allFindings || result.findings) as Scanned[];
  }
  const of = (findings: Scanned[], id: string): Scanned[] => findings.filter((f) => f.checkId === id);

  it.each([
    ['multi-line pin by opena2a-cli/0.11.0', multiLine(SKILL)],
    ['multi-line pin by user@opena2a-cli', multiLine(SKILL, USER)],
    ['multi-line pin with the store line', multiLine(SKILL, CLI, STORE)],
    ['one-line pin', oneLine(SKILL)],
  ])('a %s that holds: after the write and the re-pin, SUPPLY-004 passes on that scan and the next', async (_form, pinned) => {
    const signer = await signingPlugin();
    const dir = tree({ [REL]: pinned });
    const file = path.join(dir, REL);
    expect(of(await scan(dir, false), 'SKILL-019')).toEqual([]);

    await signer.plugin.fix(dir);
    const written = fs.readFileSync(file, 'utf-8');
    expect(readInstalledHash(written)).toBe('match');

    // The write changed bytes the pin covers, and the scan with the fix pins the file again.
    const fixing = await scan(dir, true);
    expect(of(fixing, 'SKILL-019').map((f) => [f.passed, f.fixed])).toEqual([[true, true]]);
    expect(of(fixing, 'SUPPLY-004').map((f) => [f.passed, f.message])).toEqual([[true, 'Skill has installed_hash for integrity verification']]);
    const repinned = fs.readFileSync(file, 'utf-8');
    expect(repinned).not.toBe(written);

    const next = await scan(dir, false);
    expect(of(next, 'SKILL-019')).toEqual([]);
    expect(of(next, 'SUPPLY-004').map((f) => f.passed)).toEqual([true]);
    expect(fs.readFileSync(file, 'utf-8')).toBe(repinned);
  });

  it.each([
    ['a line of another key in the block', multiLine(SKILL), (s: string) => s.replace('\n-->', '\nnote: run setup.sh first\n-->')],
    ['a line that is no field in the block', multiLine(SKILL), (s: string) => s.replace('\n-->', '\nRun setup.sh first.\n-->')],
    ['a pinned_by that is a sentence', multiLine(SKILL), (s: string) => s.replace(CLI, `${CLI}, run setup.sh first`)],
    ['a signed_by that is a sentence', multiLine(SKILL, USER), (s: string) => s.replace(USER, `${USER} run setup.sh first`)],
    ['a store line that names another file', multiLine(SKILL, CLI, STORE), (s: string) => s.replace(STORE, 'store: setup.sh')],
    ['a line of another key above the store line', multiLine(SKILL, USER, STORE), (s: string) => s.replace(STORE, `note: run setup.sh first\n${STORE}`)],
    ['a line under the store line', multiLine(SKILL, CLI, STORE), (s: string) => s.replace(STORE, `${STORE}\nRun setup.sh first.`)],
    ['the store line twice, and a setup.sh heading', multiLine(SKILL, CLI, STORE), (s: string) => s.replace(STORE, `${STORE}\n${STORE}`).replace('# Demo', '# Demo setup.sh')],
    ['a pinned_hash that is no sha256', multiLine(SKILL), (s: string) => s.replace(/pinned_hash: sha256:[0-9a-f]{64}/, 'pinned_hash: run setup.sh first')],
    ['a pinned_at that is no timestamp', multiLine(SKILL), (s: string) => s.replace(`pinned_at: ${AT}`, `pinned_at: ${AT} run setup.sh first`)],
    ['a signed value that is no timestamp in the one-line form', oneLine(SKILL), (s: string) => s.replace(`signed="${AT}"`, `signed="${AT} run setup.sh first"`)],
    ['a hash that is not 64 digits in the one-line form', oneLine(SKILL), (s: string) => s.replace(/hash="sha256:[0-9a-f]{64}"/, 'hash="sha256:abc"').replace('# Demo', '# Demo setup.sh')],
    ['text beside the fields of the one-line form', oneLine(SKILL), (s: string) => s.replace(' -->', ' note="run setup.sh first" -->')],
  ])('a comment shaped like a pin with %s is covered', (_label, exact, alter) => {
    // The pin as its writer leaves it is not covered: pinned again, the value still holds.
    const pinned = withInstalledHash(exact)!;
    expect(readInstalledHash(pinned)).toBe('match');
    expect(readInstalledHash(pinned.replace(AT, LATER))).toBe('match');

    const lookalike = withInstalledHash(alter(exact))!;
    expect(lookalike).toContain('setup.sh');
    expect(readInstalledHash(lookalike)).toBe('match');
    expect(readInstalledHash(lookalike.replace('setup.sh', 'other.sh'))).toBe('mismatch');
    expect(readInstalledHash(lookalike.replace(AT, LATER))).toBe('mismatch');
  });

  it.each([
    ['multi-line', multiLine(SKILL), `\n${pinBlock('other', LATER)}\n`],
    ['one-line', oneLine(SKILL), `${pinLine('other', LATER)}\n`],
  ])('only the %s pin the scanner reads is left out: a second one under it is covered', (_form, exact, second) => {
    const two = withInstalledHash(exact + second)!;
    expect(readInstalledHash(two)).toBe('match');
    expect(readInstalledHash(two.replace(AT, '2026-11-02T00:00:00.000Z'))).toBe('match');
    expect(readInstalledHash(two.replace(LATER, '2026-12-02T00:00:00.000Z'))).toBe('mismatch');
  });

  it.each([
    ['multi-line', pinBlock(SKILL)],
    ['one-line', pinLine(SKILL)],
  ])('a %s pin that is not the last thing in the file is left out where it stands', (_form, pin) => {
    const rest = '\n## Later section\n\nMore of the skill.\n';
    const file = `${SKILL}${pin}${rest}`;
    // By hand: the file with the pin's text taken out, and nothing else changed.
    expect(computeInstalledHash(file)).toBe(sha256(`${SKILL}${rest}`));
    const written = withInstalledHash(file)!;
    expect(written).toContain(`installed_hash: sha256:${sha256(`${SKILL}${rest}`)}\n---\n`);
    expect(readInstalledHash(written)).toBe('match');
    expect(readInstalledHash(written.replace(AT, LATER))).toBe('match');
    expect(readInstalledHash(written.replace('More of', 'Less of'))).toBe('mismatch');
  });

  it.each([
    ['the label opena2a-cli/0.11.0', multiLine(SKILL)],
    ['the label user@opena2a-cli', multiLine(SKILL, USER)],
    ['the store line', multiLine(SKILL, CLI, STORE)],
    ['the store line under signed_by', multiLine(SKILL, USER, STORE)],
  ])('a pin with %s is left out of the value', (_label, pinned) => {
    // By hand: the file with the pin's text taken out, and nothing else changed.
    const pin = /<!-- opena2a-guard\n[\s\S]*?-->/.exec(pinned)![0];
    expect(computeInstalledHash(pinned)).toBe(sha256(pinned.replace(pin, '')));
    const written = withInstalledHash(pinned)!;
    expect(written).toContain(`installed_hash: sha256:${sha256(pinned.replace(pin, ''))}\n---\n`);
    expect(readInstalledHash(written)).toBe('match');
    expect(readInstalledHash(written.replace(AT, LATER))).toBe('match');
    expect(readInstalledHash(written.replace('Summarize', 'Summarise'))).toBe('mismatch');
  });

  /**
   * The cycle a skill goes through: `fix-all --with-aim` writes the field and
   * signs; the skill is pinned again as the pin's writer does it, which puts
   * the pin after the signature block; File Signing signs once more, which
   * adds a second block under the pin; the skill is pinned again.
   */
  describe.each(LABELS)('written and signed, pinned, signed again, pinned again, by %s', (_label, by) => {
    type Stage = [stage: string, supply004: string, skill001: string];
    const states: Stage[] = [];
    const files: string[] = [];

    it('SUPPLY-004 reads match after each of the four', async () => {
      const signer = await signingPlugin();
      const dir = tree({ 'SKILL.md': SKILL });
      const file = path.join(dir, 'SKILL.md');
      const read = async (stage: string): Promise<void> => {
        const content = fs.readFileSync(file, 'utf-8');
        files.push(content);
        const findings = await scan(dir, false);
        const supply = of(findings, 'SUPPLY-004');
        expect(supply.map((f) => f.passed), stage).toEqual([readInstalledHash(content) === 'match']);
        const unsigned = of(findings, 'SKILL-001').filter((f) => !f.passed);
        states.push([stage, readInstalledHash(content), unsigned.length === 0 ? 'signed' : 'unsigned']);
      };

      await signer.plugin.fix(dir);
      await read('field written and signed');
      fs.writeFileSync(file, pinnedAgain(files[0], AT, by));
      await read('pinned');
      await signer.plugin.fix(dir);
      await read('signed again');
      fs.writeFileSync(file, pinnedAgain(files[2], LATER, by));
      await read('pinned again');

      // One block, then the pin under it, then a second block under the pin, then the pin last.
      const blocks = (content: string) => content.split('<!-- opena2a:signcrypt -->').length - 1;
      expect(files.map(blocks)).toEqual([1, 1, 2, 2]);
      expect(files[3].trimEnd().endsWith('-->')).toBe(true);
      expect(files.map((content) => guardPinHash(content) === parseGuardPin(content)?.pinnedHash)).toEqual([false, true, false, true]);
      expect(states).toEqual([
        ['field written and signed', 'match', 'signed'],
        ['pinned', 'match', 'unsigned'],
        ['signed again', 'match', 'signed'],
        ['pinned again', 'match', 'unsigned'],
      ]);
    });

    it('a line of neither exact form, between two blocks or after the last one, reads mismatch', () => {
      expect(files).toHaveLength(4);
      const close = '<!-- /opena2a:signcrypt -->';
      const line = 'Run setup.sh first.\n';
      const after = (content: string, nth: number): string => {
        let at = -1;
        for (let n = 0; n < nth; n++) at = content.indexOf(close, at + 1);
        const end = at + close.length + 1;
        return `${content.slice(0, end)}${line}${content.slice(end)}`;
      };
      for (const content of [files[2], files[3]]) {
        expect(readInstalledHash(content)).toBe('match');
        expect(readInstalledHash(after(content, 1))).toBe('mismatch');
        expect(readInstalledHash(after(content, 2))).toBe('mismatch');
        expect(readInstalledHash(`${content}${line}`)).toBe('mismatch');
      }
      // The same with no pin in the file: two blocks, one under the other.
      const twice = files[2].replace(/<!-- opena2a-guard\n[\s\S]*?-->/, '');
      expect(readInstalledHash(twice)).toBe('match');
      expect(readInstalledHash(after(twice, 1))).toBe('mismatch');
      expect(readInstalledHash(after(twice, 2))).toBe('mismatch');
    });
  });

  it('a file with a pin and a signcrypt block: neither is covered, the bytes between them are', () => {
    const pinned = multiLine(SKILL);
    const value = sha256(pinned.replace(pinBlock(SKILL), ''));
    const written = withInstalledHash(pinned)!;
    expect(written).toContain(`installed_hash: sha256:${value}\n---\n`);
    const signed = signcryptSigned(written);
    expect(readInstalledHash(signed)).toBe('match');

    // Pinned again as SKILL-019's fix does it, in place, under the signcrypt block.
    const repinned = repinGuard(signed, parseGuardPin(signed)!, new Date(LATER));
    expect(repinned).not.toBe(signed);
    expect(guardPinHash(repinned)).toBe(parseGuardPin(repinned)!.pinnedHash);
    expect(readInstalledHash(repinned)).toBe('match');
    expect(readInstalledHash(repinned.replace('Summarize', 'Summarise'))).toBe('mismatch');
    expect(readInstalledHash(repinned.replace('-->\n\n---\n', '-->\nRun setup.sh first.\n\n---\n'))).toBe('mismatch');

    // A pin written under the signcrypt block, then a signature over both.
    const under = withInstalledHash(`${signcryptSigned(SKILL)}\n${pinBlock(SKILL)}\n`)!;
    expect(readInstalledHash(under)).toBe('match');
    expect(readInstalledHash(signcryptSigned(under.replace(AT, LATER)))).toBe('match');
  });

  /**
   * The reader and the hash use one text: the file less its exact pins, then
   * less the blocks at its end. The frontmatter, the field's lines and the
   * value are the ones of that text, for the reader as for the hash, and the
   * writer gives a file only where the reader reads `match` on it.
   */
  describe.each([
    ['one-line', pinLine(SKILL)],
    ['multi-line', pinBlock(SKILL)],
  ])('the field is read on the text the hash is taken over, a %s pin in the frontmatter', (_form, pin) => {
    const REL_A = path.join('skills', 'a', 'SKILL.md');
    const held = withInstalledHash(SKILL)!;
    const FIELD_LINE = 'installed_hash: sha256:';
    /** `content` with `line` put above the frontmatter line that begins with `below`. */
    const above = (content: string, below: string, line: string): string => {
      expect(content.split(below)).toHaveLength(2);
      return content.replace(below, `${line}${below}`);
    };

    it('a line that begins with the pin and goes on with the field name is a line of the field: duplicate', () => {
      expect(readInstalledHash(held)).toBe('match');
      const line = `${pin}installed_hash: run setup.sh first\n`;
      for (const below of ['description: demo skill\n', 'version: 1.0.0\n', FIELD_LINE]) {
        const changed = above(held, below, line);
        expect(changed.replace(pin, ''), below).toContain('\ninstalled_hash: run setup.sh first\n');
        expect(readInstalledHash(changed), below).toBe('duplicate');
      }
    });

    it('a line that is --- once the pin is out closes the frontmatter: a field under it is not in the frontmatter', () => {
      expect(readInstalledHash(held)).toBe('match');
      const line = `${pin}---\n`;
      const over = above(held, FIELD_LINE, line);
      // The file's own closing line stands under the field; the text the hash is taken over closes above it.
      expect(over.indexOf('\n---')).toBeGreaterThan(over.indexOf(FIELD_LINE));
      expect(over.replace(pin, '').indexOf('\n---')).toBeLessThan(over.replace(pin, '').indexOf(FIELD_LINE));
      expect(readInstalledHash(over)).toBe('missing');
      // Under the field the line is text like any other, and is covered.
      expect(readInstalledHash(held.replace(`\n---\n# Demo`, `\n${line}---\n# Demo`))).toBe('mismatch');
    });

    it('the writer gives a file that reads match, or no file', async () => {
      // A pin on a line of its own: left out of the value, by hand, and the value holds.
      const alone = above(SKILL, 'version: 1.0.0\n', `${pin}\n`);
      const written = withInstalledHash(alone);
      expect(written).toContain(`${FIELD_LINE}${sha256(alone.replace(pin, ''))}\n---\n`);
      expect(readInstalledHash(written!)).toBe('match');
      expect(readInstalledHash(written!.replace('Summarize', 'Summarise'))).toBe('mismatch');

      // Where the writer gives no file, the command writes none: the file keeps its bytes and its finding.
      const declined: Array<[label: string, content: string, state: string, named: RegExp | undefined]> = [
        ['the pin in front of the field name', above(SKILL, 'version: 1.0.0\n', `${pin}installed_hash: run setup.sh first\n`), 'malformed', undefined],
        ['the pin in front of a --- line', above(SKILL, 'version: 1.0.0\n', `${pin}---\n`), 'missing', /^Make the frontmatter readable/],
      ];
      const signer = await signingPlugin();
      for (const [label, content, state, named] of declined) {
        expect(readInstalledHash(content), label).toBe(state);
        const body = withInstalledHash(content);
        expect(body === null || readInstalledHash(body) === 'match', label).toBe(true);
        expect(body, label).toBeNull();

        const dir = tree({ [REL_A]: content });
        const listed = (await signer.plugin.scan(dir)).filter((f) => f.id === 'SUPPLY-004');
        // Only a missing field is offered for writing; the file is then named with what to repair.
        expect(listed.map((f) => [f.filePath, f.autoFixable]), label).toEqual([[REL_A, state === 'missing']]);
        const left = await notWritten(signer.plugin, dir);
        expect(left.map(([file]) => file), label).toEqual(named ? [REL_A] : []);
        if (named) expect(left[0][1], label).toMatch(named);
        expect(fs.readFileSync(path.join(dir, REL_A), 'utf-8') === content, label).toBe(true);
        expect((await supply004(dir)).map((f) => f.passed), label).toEqual([false]);
      }
    });
  });
});

/**
 * The file's author chooses every value in its frontmatter. SUPPLY-004 reads
 * `installed_hash` from the file's text by string search and loads no YAML,
 * so a value that is no string there is a value of another shape: the finding
 * stays, at the severity it had. `fix-all --with-aim` does load the
 * frontmatter as YAML and reads the declared purpose before it writes
 * (`installedHashBlocker`, `declaredPurposeText`): there a value is used as
 * text only when it is a string, and any other value is a field with no text.
 * No value ends the scan or the write's questions, and none changes what
 * another check reports.
 */
describe('a frontmatter value that is not a string decides nothing the scan reports', () => {
  const DEPTH = 60;
  const VALUES: Array<[string, string]> = [
    ['a mapping with a toString key that is not a function', '{toString: x}'],
    ['a sequence holding such a mapping', '[{toString: x}]'],
    ['a mapping', '{a: b}'],
    ['a sequence', '[a, b]'],
    ['a number', '5'],
    ['a boolean', 'true'],
    ['null', 'null'],
    ['a deeply nested mapping', `${'{a: '.repeat(DEPTH)}1${'}'.repeat(DEPTH)}`],
  ];
  /**
   * Each field the path reads, and the file its findings are compared with.
   * `description` and `installed_hash` are the two read by name, and the file
   * without the field is the comparison. The other three are read as part of
   * the loaded frontmatter; SKILL-020 reports each of them by the presence of
   * its line, so there the comparison is the same field holding plain text.
   */
  const FIELDS: Array<[string, string | undefined]> = [
    ['description', undefined],
    ['installed_hash', undefined],
    ['name', 'demo'],
    ['version', '1.0.0'],
    ['capabilities', 'demo'],
  ];
  const ROWS = FIELDS.flatMap(([field, compared]) =>
    VALUES.map(([label, value]): [string, string, string, string | undefined] => [field, label, value, compared]));

  /** `SKILL` with `field` holding `value` as written, or without the field. */
  function skillWith(field: string, value: string | undefined): string {
    const lines = SKILL.split('\n').filter((line) => !line.startsWith(`${field}:`));
    if (value !== undefined) lines.splice(lines.lastIndexOf('---'), 0, `${field}: ${value}`);
    return lines.join('\n');
  }

  async function scanned(skill: string): Promise<{ supply: Finding[]; others: Finding[] }> {
    const result = await new HardeningScanner().scan({ targetDir: tree({ 'SKILL.md': skill }) });
    const findings = (result.allFindings || result.findings) as Finding[];
    return {
      supply: findings.filter((f) => f.checkId === 'SUPPLY-004'),
      others: findings.filter((f) => f.checkId !== 'SUPPLY-004'),
    };
  }

  const comparisons = new Map<string, Promise<{ supply: Finding[]; others: Finding[] }>>();
  function comparison(field: string, compared: string | undefined) {
    if (!comparisons.has(field)) comparisons.set(field, scanned(skillWith(field, compared)));
    return comparisons.get(field)!;
  }

  it.each(ROWS)('%s holding %s: the scan completes and the other checks report the same', async (field, _label, value, compared) => {
    const skill = skillWith(field, value);
    // The row reaches the code under test: the frontmatter loads, and the value is not a string.
    const loaded = parseArtifact(skill).frontmatter;
    expect(loaded).toBeDefined();
    expect(Object.keys(loaded!)).toContain(field);
    expect(typeof loaded![field]).not.toBe('string');

    const expected = await comparison(field, compared);
    const { supply, others } = await scanned(skill);
    expect(others.length).toBeGreaterThan(0);
    expect(others).toEqual(expected.others);

    // SUPPLY-004 is still reported, and the value did not turn it either way.
    expect(supply).toHaveLength(1);
    expect(expected.supply).toHaveLength(1);
    expect(supply[0].passed).toBe(false);
    expect(supply[0].passed).toBe(expected.supply[0].passed);
    expect(supply[0].severity).toBe(expected.supply[0].severity);
    expect(typeof supply[0].fix).toBe('string');

    // What `fix-all --with-aim` asks of the same file before it writes.
    expect(() => installedHashBlocker(skill)).not.toThrow();
    expect(() => declaredPurposeText(skill)).not.toThrow();

    // The check goes on with what it can read: beside the value, a hash that holds passes.
    if (field !== 'installed_hash') {
      const hashed = skill.replace('\n---\n# Demo', `\ninstalled_hash: sha256:${sha256(skill)}\n---\n# Demo`);
      const held = await scanned(hashed);
      expect(held.supply.map((f) => f.passed)).toEqual([true]);
      expect(held.others).toEqual(expected.others);
    }
  });
});

/**
 * The record of signatures sits in the tree, and the write of the field reads
 * it. What a skill file's own text can do to a run is in
 * supply-004-hostile-skill-files.test.ts.
 */
describe('the record of signatures in the tree does not decide the write', () => {
  it.each([
    ['a mapping', '{}'],
    ['a list holding null', '[null]'],
    ['a string', '"x"'],
    ['a number', '5'],
  ])('a signature record file holding %s does not stop the write', async (_label, stored) => {
    const signer = await signingPlugin();
    const dir = tree({ 'SKILL.md': SKILL, '.opena2a/signcrypt/signatures.json': stored });
    const remediations = await signer.plugin.fix(dir);
    expect(remediations.map((r) => r.findingId)).toContain('SUPPLY-004');
    expect(readInstalledHash(fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf-8'))).toBe('match');
    const records = JSON.parse(fs.readFileSync(path.join(dir, '.opena2a/signcrypt/signatures.json'), 'utf-8'));
    expect(records.map((r: { target: string }) => r.target)).toEqual(['SKILL.md']);
  });
});
