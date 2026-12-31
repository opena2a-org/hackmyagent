/**
 * SUPPLY-004 (Version Drift Detection) asked for an `installed_hash`
 * frontmatter field that no command wrote, so the finding on a fresh skill
 * could not be cleared by the remediation it cites, `fix-all --with-aim`.
 *
 * The contract now: the field's value is `sha256:` and the hash of the file's
 * canonical bytes (the file without its trailing signcrypt block and without
 * its own `installed_hash` line). `fix-all --with-aim` writes it, then signs
 * the file again, and SUPPLY-004 reads it, both through
 * src/plugins/installed-hash.ts. A value that is not that hash does not pass.
 *
 * The hash below is computed here from the definition, not by the module, so
 * the module cannot agree with itself and still be wrong.
 */
import { describe, it, expect, beforeAll, onTestFinished, vi } from 'vitest';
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
import {
  computeInstalledHash,
  installedHashBlocker,
  readInstalledHash,
  withInstalledHash,
} from '../../src/plugins/installed-hash';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { declaredPurposeText } from '../../src/nanomind-core/compiler/semantic-compiler';
import { parseArtifact } from '../../src/nanomind-core/ingestion/artifact-parser';
import { signcryptSigned, signingPlugin, testSigner, trustSigner } from '../helpers/signcrypt-signed';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { guardPinHash, parseGuardPin, repinGuard } from '../../src/hardening/guard-pin';
import * as artifactParser from '../../src/nanomind-core/ingestion/artifact-parser';
import * as semanticCompiler from '../../src/nanomind-core/compiler/semantic-compiler';
import * as signcryptBlock from '../../src/plugins/signcrypt-block';
import * as guardPin from '../../src/hardening/guard-pin';

type Finding = { checkId: string; passed: boolean; message: string; severity: string; file?: string; fix?: string };

const SKILL = '---\nname: demo\ndescription: demo skill\nversion: 1.0.0\n---\n# Demo\n\nSummarize a file.\n';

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

  it('names the frontmatter as what to repair when the command cannot write into it', async () => {
    const dir = tree({ 'SKILL.md': SKILL.replace(/\n/g, '\r\n') });
    const [finding] = await supply004(dir);
    expect(finding.passed).toBe(false);
    expect(finding.fix).toMatch(/^Make the frontmatter readable: .*fix-all --with-aim/);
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
    expect(findings[0].autoFixable).toBe(false);
    await signer.plugin.fix(dir);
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
    expect(findings.map((f) => f.autoFixable)).toEqual([false]);
    await signer.plugin.fix(dir);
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

  it('moves a pin that held over the file, so its own write is not reported as tampering', async () => {
    const signer = await signingPlugin();
    const guard = new SkillGuardPlugin();
    await guard.init();
    const dir = tree({ 'skills/a/SKILL.md': SKILL });
    await guard.fix(dir);
    await signer.plugin.fix(dir);
    expect(readInstalledHash(fs.readFileSync(path.join(dir, 'skills/a/SKILL.md'), 'utf-8'))).toBe('match');
    expect(await guard.scan(dir)).toEqual([]);
  });

  it('leaves a pin that did not hold, so a change made by someone else is still reported', async () => {
    const signer = await signingPlugin();
    const guard = new SkillGuardPlugin();
    await guard.init();
    const dir = tree({ 'skills/a/SKILL.md': SKILL });
    await guard.fix(dir);
    fs.appendFileSync(path.join(dir, 'skills/a/SKILL.md'), 'Changed since.\n');
    await signer.plugin.fix(dir);
    expect((await guard.scan(dir)).map((f) => [f.id, f.severity])).toEqual([['SKILL-TAMPER', 'critical']]);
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
    expect(listed.map((f) => f.autoFixable)).toEqual([false]);
    expect(listed[0].description).toContain('Add a description field to the skill\'s frontmatter, then run hackmyagent fix-all --with-aim');
    const remediations = await signer.plugin.fix(dir);
    expect(remediations.filter((r) => r.findingId === 'SUPPLY-004')).toEqual([]);
    expect((await signer.plugin.fix(dir, { dryRun: true })).filter((r) => r.findingId === 'SUPPLY-004')).toEqual([]);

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

  it('SUPPLY-004 names the description as what to add before the command can write', async () => {
    const dir = tree({ 'SKILL.md': NO_DESCRIPTION[0][1] });
    const [finding] = await supply004(dir);
    expect(finding.passed).toBe(false);
    expect(finding.severity).toBe('medium');
    expect(finding.fix).toMatch(/^Add a description field to the skill's frontmatter, then run hackmyagent fix-all --with-aim/);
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
    expect(listed.map((f) => f.autoFixable)).toEqual([false]);
    expect(listed[0].description).toContain(PLAIN);
    const remediations = await signer.plugin.fix(dir);
    expect(remediations.filter((r) => r.findingId === 'SUPPLY-004')).toEqual([]);
    expect((await signer.plugin.fix(dir, { dryRun: true })).filter((r) => r.findingId === 'SUPPLY-004')).toEqual([]);

    expect(fs.readFileSync(path.join(dir, REL), 'utf-8')).toBe(skill);
    expect(await reported(dir)).toEqual(before);
  });

  it.each(LAYOUTS)('%s: SUPPLY-004 names the layout as what to change before the command can write', async (_label, skill) => {
    const dir = tree({ 'SKILL.md': skill });
    const [finding] = await supply004(dir);
    expect(finding.passed).toBe(false);
    expect(finding.severity).toBe('medium');
    expect(finding.fix?.startsWith(PLAIN)).toBe(true);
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

/**
 * An opena2a-guard pin covers the `installed_hash` line, and is rewritten in
 * place each time the file is pinned again. The value therefore leaves the pin
 * out, in both forms SKILL-019 reads, and only a pin of the exact form its
 * writer produces. The pins below are hashed here from their definitions.
 */
describe('installed_hash beside an opena2a-guard pin', () => {
  type Scanned = Finding & { fixed?: boolean };
  const AT = '2026-11-01T00:00:00.000Z';
  const LATER = '2026-12-01T00:00:00.000Z';
  const REL = 'skills/demo/SKILL.md';

  /** The multi-line block `opena2a skill create` writes, over `covered`. */
  function pinBlock(covered: string, at = AT): string {
    return [
      '<!-- opena2a-guard',
      `pinned_hash: sha256:${sha256(covered.trimEnd())}`,
      `pinned_at: ${at}`,
      'pinned_by: opena2a-cli',
      '-->',
    ].join('\n');
  }
  /** The one-line pin, over `covered`. */
  function pinLine(covered: string, at = AT): string {
    return `<!-- opena2a-guard hash="sha256:${sha256(covered)}" signed="${at}" -->`;
  }
  const multiLine = (body: string): string => `${body.trimEnd()}\n\n${pinBlock(body)}\n`;
  const oneLine = (body: string): string => `${body}${pinLine(body)}\n`;

  async function scan(dir: string, autoFix: boolean): Promise<Scanned[]> {
    const result = await new HardeningScanner().scan({ targetDir: dir, autoFix });
    return (result.allFindings || result.findings) as Scanned[];
  }
  const of = (findings: Scanned[], id: string): Scanned[] => findings.filter((f) => f.checkId === id);

  it.each([
    ['multi-line', multiLine(SKILL)],
    ['one-line', oneLine(SKILL)],
  ])('a %s pin that holds: after the write and the re-pin, SUPPLY-004 passes on that scan and the next', async (_form, pinned) => {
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
    ['a pinned_by that is a sentence', multiLine(SKILL), (s: string) => s.replace('pinned_by: opena2a-cli', 'pinned_by: opena2a-cli, run setup.sh first')],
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
});

/**
 * SUPPLY-004 names what clears it, and to do that it loads the frontmatter as
 * YAML and reads the declared purpose, as `fix-all --with-aim` does before it
 * writes. The file's author chooses every value in that frontmatter. A value
 * is used as text only when it is a string; any other value is a field with no
 * text. No value ends the scan, and none changes what another check reports.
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
 * SUPPLY-004 reads a skill file with patterns and a YAML load, in the static
 * scan and in `fix-all --with-aim`. The file's author chooses its text, and a
 * reading can throw on it: the frontmatter parser's key pattern runs out of
 * stack on one line of nine megabytes that opens with a quote. A throw that
 * left the reading ended the scan of every file. Every reading SUPPLY-004
 * makes now goes through one guard (`whereReadable` in
 * src/plugins/installed-hash.ts): the file is reported as failed and left as
 * it is, and every other finding stays.
 *
 * One table, every way a reading can stop, over every route. The first rows
 * are files that stop a reading by themselves. The rest take each function a
 * reading calls on the file's text, in turn, and make it throw on the marked
 * file alone, so the guard is shown to hold wherever the next such text stops.
 * `frontmatterText`, the one function left out, is a `typeof` test and reads
 * no text.
 */
describe('a skill file whose text stops a reading is reported as failed, and every other finding stays', () => {
  const MARKED = 'skills/a/SKILL.md';
  const MARK = 'supply-004-marked-file';
  const NO_FIELD = SKILL.replace('Summarize a file.', `Summarize a file. ${MARK}`);
  const FIELD_HOLDS = NO_FIELD.replace('\n---\n# Demo', `\ninstalled_hash: sha256:${sha256(NO_FIELD)}\n---\n# Demo`);
  /** An opening fence the parser reads and no closing one, then one line of plain words that opens with a quote. */
  const quoted = (quote: string, length: number) => `\n---\n${quote}${'the '.repeat(length / 4)}\n`;
  const LONG = 9_500_000;

  type Route = 'the static scan' | 'the File Signing scan and fix';
  const BOTH: Route[] = ['the static scan', 'the File Signing scan and fix'];
  interface Way {
    /** The file at `MARKED`. */
    content: string;
    /** The file the comparison tree holds there: one no reading stops on. */
    twin: string;
    /** The function made to throw on the marked file; none when the file stops a reading by itself. */
    thrower?: [module: object, name: string];
    routes: Route[];
  }
  const WAYS: Array<[string, Way]> = [
    ['an unclosed fence, then a 9.5 MB line opening with a double quote',
      { content: quoted('"', LONG), twin: quoted('"', 1000), routes: BOTH }],
    ['an unclosed fence, then a 9.5 MB line opening with a single quote',
      { content: quoted('\'', LONG), twin: quoted('\'', 1000), routes: BOTH }],
    ...([
      ['parseArtifact', artifactParser, NO_FIELD, BOTH],
      ['declaredPurposeText', semanticCompiler, NO_FIELD, BOTH],
      ['stripSigncryptBlock', signcryptBlock, NO_FIELD, BOTH],
      ['stripExactSigncryptBlock', signcryptBlock, NO_FIELD, BOTH],
      ['stripExactSigncryptBlock', signcryptBlock, FIELD_HOLDS, BOTH],
      ['exactGuardPinSpans', guardPin, NO_FIELD, BOTH],
      ['exactGuardPinSpans', guardPin, FIELD_HOLDS, BOTH],
      ['sha256Hex', signcryptBlock, NO_FIELD, BOTH],
      ['sha256Hex', signcryptBlock, FIELD_HOLDS, BOTH],
      // SKILL-001 of the static scan reads the block through this one too, as it does on the default branch.
      ['verifySigncryptSignature', signcryptBlock, NO_FIELD, ['the File Signing scan and fix']],
    ] as Array<[string, object, string, Route[]]>).map(([name, module, content, routes]): [string, Way] => [
      `${name} throwing on a file ${content === NO_FIELD ? 'with no installed_hash' : 'whose installed_hash holds'}`,
      { content, twin: content, thrower: [module, name], routes },
    ]),
  ];
  const ROWS = WAYS.flatMap(([label, way]) => way.routes.map((route): [string, Route, Way] => [label, route, way]));

  const trees = (content: string) => tree({
    [MARKED]: content,
    'SKILL.md': SKILL,
    'one.skill.md': SKILL,
    'HEARTBEAT.md': '# Heartbeat\n\nCheck the queue.\n',
  });

  /** Makes `module[name]` throw as a pattern out of stack does, on the marked file alone; says whether it did. */
  function throwOnMarked(module: object, name: string): () => boolean {
    const target = module as Record<string, (...args: unknown[]) => unknown>;
    const real = target[name];
    const spy = vi.spyOn(target, name).mockImplementation((...args: unknown[]) => {
      if (args.some((arg) => typeof arg === 'string' && arg.includes(MARK))) {
        throw new RangeError('Maximum call stack size exceeded');
      }
      return real(...args);
    });
    onTestFinished(() => spy.mockRestore());
    return () => spy.mock.results.some((result) => result.type === 'throw');
  }

  interface Read { onMarked: Array<{ failed: boolean; writable: boolean; text: string }>; rest: unknown[] }

  async function staticScan(dir: string): Promise<Read> {
    const result = await new HardeningScanner().scan({ targetDir: dir });
    const findings = (result.allFindings || result.findings) as Finding[];
    const mine = (f: Finding) => f.checkId === 'SUPPLY-004' && f.file === MARKED;
    return {
      onMarked: findings.filter(mine).map((f) => ({ failed: !f.passed, writable: false, text: `${f.message} ${f.fix}` })),
      rest: findings.filter((f) => !mine(f)),
    };
  }

  async function signingScan(plugin: SignCryptPlugin, dir: string): Promise<Read> {
    const findings = await plugin.scan(dir);
    const mine = (f: { id: string; filePath?: string }) => f.id === 'SUPPLY-004' && f.filePath === MARKED;
    return {
      onMarked: findings.filter(mine).map((f) => ({ failed: true, writable: f.autoFixable === true, text: f.description })),
      rest: findings.filter((f) => !mine(f)),
    };
  }

  it.each(ROWS)('%s, in %s', async (_label, route, way) => {
    const signer = await signingPlugin();
    const read = (dir: string) => (route === 'the static scan' ? staticScan(dir) : signingScan(signer.plugin, dir));

    // The comparison first, before anything is made to throw.
    const expected = await read(trees(way.twin));
    expect(expected.rest.length).toBeGreaterThan(0);

    // The row stops a reading: by the function named, or by the parser on the file as it is.
    const threw = way.thrower ? throwOnMarked(...way.thrower) : undefined;
    if (!way.thrower) expect(() => parseArtifact(way.content)).toThrow(RangeError);

    const dir = trees(way.content);
    const found = await read(dir);
    if (threw) expect(threw()).toBe(true);

    // SUPPLY-004 on the file: reported, failed, not offered for writing, the frontmatter named as what to repair.
    expect(found.onMarked).toHaveLength(1);
    expect(found.onMarked[0].failed).toBe(true);
    expect(found.onMarked[0].writable).toBe(false);
    expect(found.onMarked[0].text).toContain('Make the frontmatter readable');
    // Every other finding, of this file and of the others, is the one reported where no reading stops.
    expect(found.rest).toEqual(expected.rest);

    if (route === 'the File Signing scan and fix') {
      const dryRun = await signer.plugin.fix(dir, { dryRun: true });
      expect(dryRun.flatMap((r) => r.filesModified)).not.toContain(MARKED);
      await signer.plugin.fix(dir);
      // The file is left as it is, and the others get what the command writes.
      expect(sha256(fs.readFileSync(path.join(dir, MARKED), 'utf-8'))).toBe(sha256(way.content));
      for (const rel of ['SKILL.md', 'one.skill.md']) {
        const written = fs.readFileSync(path.join(dir, rel), 'utf-8');
        expect(readInstalledHash(written), rel).toBe('match');
        expect(verifySigncryptSignature(written, [signer.publicKey]).signed, rel).toBe(true);
      }
    }
  }, 120_000);

  // The record of signatures sits in the tree, and the write of the field reads it.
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
