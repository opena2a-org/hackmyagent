export const VERSION = '0.1.0';

import type {
  OpenA2APlugin,
  PluginMetadata,
  PluginStatus,
  Finding,
  Remediation,
  FixOptions,
  OtherWrite,
  PluginInitOptions,
} from './core';
import { fixAllowedByPolicy } from './core';
import type { AIMCore } from '@opena2a/aim-core';
import { resolveProjectStore, storedIdentityPublicKey, type ProjectStore } from '../store/project-store';
import {
  buildSigncryptBlock,
  sha256Hex,
  signcryptSignedBytes,
  stripSigncryptBlock,
  trustedSignersFor,
  verifySigncryptSignature,
} from './signcrypt-block';
import { readInstalledHash, describeInstalledHash, REWRITE_INSTALLED_HASH } from './installed-hash';
// The write's own questions: used by `fix` below and by nothing the scan runs.
import { withInstalledHash, installedHashBlocker, REPAIR_FRONTMATTER } from './installed-hash-write';
import { skillIsPinned, SKILL_PINS_FILE } from './skillguard';
import { SKILL_WALK_DOT_DIRS } from '../hardening/skill-walk-dirs';
import * as fs from 'fs';
import * as path from 'path';
import * as crypto from 'crypto';

// --- Types ---

export interface SignatureRecord {
  target: string;
  hash: string;
  signature: string;
  signerPublicKey: string;
  signedAt: string;
  expiresAt?: string;
}

export interface SignCryptConfig {
  maxHeartbeatAge?: number; // seconds, default 604800 (7 days)
  /**
   * The run was asked for an identity and, writing nothing, created none
   * (`fix-all --with-aim --dry-run`): list what a run with one would write.
   */
  previewWithIdentity?: boolean;
}

// --- Constants ---

const SIGNATURE_DIR = '.opena2a/signcrypt';
const SIGNATURES_FILE = 'signatures.json';
const MAX_HEARTBEAT_AGE_SECONDS = 604800; // 7 days
const MAX_SCAN_DEPTH = 5;

// --- Scan helpers ---

function findFiles(
  dir: string,
  pattern: RegExp,
  depth: number = 0,
  enterDir: (name: string) => boolean = () => true,
): string[] {
  if (depth > MAX_SCAN_DEPTH) return [];

  const results: string[] = [];
  try {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === 'node_modules' || entry.name === '.git') continue;

      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!enterDir(entry.name)) continue;
        results.push(...findFiles(fullPath, pattern, depth + 1, enterDir));
      } else if (pattern.test(entry.name)) {
        results.push(fullPath);
      }
    }
  } catch {
    // Not readable
  }
  return results;
}

// Signed only when a signcrypt block's signature verifies under its signer
// key: the same verifier SKILL-001 and HEARTBEAT-003 use in `secure`.
function checkForSignature(content: string, trusted: readonly string[]): boolean {
  return verifySigncryptSignature(content, trusted).signed;
}

function checkForHashPin(content: string): boolean {
  return (
    content.includes('pinned_hash:') ||
    content.includes('sha256:') ||
    content.includes('hash:')
  );
}

function scanSkillFiles(agentDir: string, trusted: readonly string[]): Finding[] {
  const findings: Finding[] = [];

  // Check root SKILL.md
  const rootSkill = path.join(agentDir, 'SKILL.md');
  if (fs.existsSync(rootSkill)) {
    const content = fs.readFileSync(rootSkill, 'utf-8');
    if (!checkForSignature(content, trusted)) {
      findings.push({
        id: 'SKILL-001',
        title: 'Unsigned skill',
        description: 'SKILL.md has no cryptographic signature. Sign with Ed25519 to verify authorship.',
        severity: 'medium',
        filePath: 'SKILL.md',
        autoFixable: true,
      });
    }
  }

  // Check *.skill.md files
  const skillFiles = findFiles(agentDir, /\.skill\.md$/);
  for (const file of skillFiles) {
    const content = fs.readFileSync(file, 'utf-8');
    const relativePath = path.relative(agentDir, file);
    if (!checkForSignature(content, trusted)) {
      findings.push({
        id: 'SKILL-001',
        title: 'Unsigned skill',
        description: `${relativePath} has no cryptographic signature. Sign with Ed25519 to verify authorship.`,
        severity: 'medium',
        filePath: relativePath,
        autoFixable: true,
      });
    }
  }

  return findings;
}

function scanHeartbeatFiles(agentDir: string, trusted: readonly string[]): Finding[] {
  const findings: Finding[] = [];

  const heartbeatFiles = [
    path.join(agentDir, 'HEARTBEAT.md'),
    ...findFiles(agentDir, /\.heartbeat\.md$/),
  ];

  for (const file of heartbeatFiles) {
    if (!fs.existsSync(file)) continue;

    const content = fs.readFileSync(file, 'utf-8');
    const relativePath = path.relative(agentDir, file);

    // HEARTBEAT-002: No hash pinning
    if (!checkForHashPin(content)) {
      findings.push({
        id: 'HEARTBEAT-002',
        title: 'No hash pinning on heartbeat',
        description: `${relativePath} has no hash pin. Pin the SHA-256 hash to detect unauthorized changes.`,
        severity: 'high',
        filePath: relativePath,
        autoFixable: true,
      });
    }

    // HEARTBEAT-003: Unsigned heartbeat
    if (!checkForSignature(content, trusted)) {
      findings.push({
        id: 'HEARTBEAT-003',
        title: 'Unsigned heartbeat',
        description: `${relativePath} has no cryptographic signature. Sign with Ed25519 to verify authorship.`,
        severity: 'high',
        filePath: relativePath,
        autoFixable: true,
      });
    }
  }

  return findings;
}

/**
 * SUPPLY-004: each skill file whose frontmatter lacks an `installed_hash` that
 * holds. The files are the ones the static scanner reads for SUPPLY-004
 * (`SKILL.md` and `*.skill.md` at any depth, links not followed), judged by
 * the same reader, and by nothing else: the listing says what state the field
 * is in, and does not ask whether a write would succeed. That is asked by
 * `fix`, one file at a time (`installedHashWrite`).
 *
 * Only a missing field is offered for writing. A value that no longer matches
 * is the drift the field exists to show: it is reported and not written over.
 */
/**
 * The largest skill file the static scan reads (MAX_FILE_SIZE in
 * src/hardening/scanner.ts). A larger one gets no SUPPLY-004 there, so it is
 * not listed here and the field is not written into it.
 */
const MAX_SCANNED_SKILL_SIZE = 10 * 1024 * 1024;

function scanInstalledHashes(agentDir: string): Finding[] {
  const findings: Finding[] = [];
  const enterDir = (name: string) => !name.startsWith('.') || SKILL_WALK_DOT_DIRS.has(name);
  for (const file of findFiles(agentDir, /^SKILL\.md$|\.skill\.md$/, 0, enterDir)) {
    let content: string;
    try {
      // A link is not written through: the file it names may sit outside the tree.
      const stat = fs.lstatSync(file);
      if (!stat.isFile() || stat.size > MAX_SCANNED_SKILL_SIZE) continue;
      content = fs.readFileSync(file, 'utf-8');
    } catch {
      continue;
    }
    const state = readInstalledHash(content);
    if (state === 'match') continue;

    const relativePath = path.relative(agentDir, file);
    findings.push({
      id: 'SUPPLY-004',
      title: state === 'missing' ? 'No installed_hash' : 'installed_hash does not hold',
      description: `${relativePath}: ${describeInstalledHash(state)}.${state === 'missing' ? '' : ` ${REWRITE_INSTALLED_HASH}`}`,
      severity: 'medium',
      filePath: relativePath,
      autoFixable: state === 'missing',
    });
  }
  return findings;
}

// --- Fix helpers ---

const MAX_FILE_SIZE = 50 * 1024 * 1024; // 50MB limit for hash computation

/**
 * Said of a skill that has a pin in the Skill Safety Scanner's pins file and
 * that this plugin would not sign: the field would be the only write into it,
 * and a write into a pinned skill is reported as SKILL-TAMPER by the next
 * scan. No pin is moved here, so the file is left as it is.
 */
const PINNED_SKILL =
  `It is pinned in ${SKILL_PINS_FILE.split(path.sep).join('/')}, and writing the field would change the file that pin holds. ` +
  'Review the skill, delete its entry from that file, then run hackmyagent fix-all --with-aim: it writes the installed_hash, and the skill is pinned again as it then stands.';

/** The message of what was thrown; nothing thrown is converted to text. */
function errorText(err: unknown): string {
  if (err instanceof Error && typeof err.message === 'string') return err.message;
  return typeof err === 'string' ? err : 'an error with no message';
}

/**
 * What `fix` writes into one skill file that has no `installed_hash`, before
 * it is signed; or why it writes nothing, as what to change by hand.
 *
 * The field is written only where the file reads the same with it as without
 * it (`installedHashBlocker`), and a file signed under another key the user
 * trusts would lose that signature on rewrite. Those questions run a parser
 * over the file's text, which is its author's, and a parser can stop on it.
 * Whatever is thrown here is caught here, for this file alone: the field is
 * not written into it, it is named with the reason, and the run goes on to
 * the next file.
 *
 * `pinnedAndLeftBySigning`: the skill has a recorded pin and no signing
 * finding, so nothing else here would write into it. It is named as pinned
 * and left as it is, before anything is asked of its text.
 */
function installedHashWrite(
  content: string,
  filePath: string,
  trusted: readonly string[],
  ownSigner: string | undefined,
  pinnedAndLeftBySigning: boolean,
): { body: string } | { reason: string } {
  if (pinnedAndLeftBySigning) return { reason: PINNED_SKILL };
  try {
    const blocker = installedHashBlocker(content, filePath);
    if (blocker) return { reason: blocker };
    const signature = verifySigncryptSignature(content, trusted);
    if (signature.signed && signature.signer !== ownSigner) {
      return {
        reason: `It is signed by ${signature.signer}, and writing the field would remove that signature. ` +
          'Ask the signer for a copy with an installed_hash, or delete the signcrypt block and run hackmyagent fix-all --with-aim to sign it yourself.',
      };
    }
    const body = withInstalledHash(content);
    return body === null ? { reason: REPAIR_FRONTMATTER } : { body };
  } catch (err) {
    return { reason: `The file could not be read for the write (${errorText(err)}). ${REPAIR_FRONTMATTER}` };
  }
}

function computeFileHash(filePath: string): string | null {
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile() || stat.size > MAX_FILE_SIZE) return null;
    const content = fs.readFileSync(filePath);
    return crypto.createHash('sha256').update(content).digest('hex');
  } catch {
    return null; // File missing, unreadable, or race condition
  }
}

export interface AppliedBlock {
  hash: string;
  /** Base64 signer key, or undefined when only the hash was pinned. */
  signer?: string;
}

/** `trusted` plus the key of the identity this plugin signs with, when it has one. */
function trustedSignersWith(trusted: readonly string[], aimCore?: AIMCore): string[] {
  const keys = [...trusted];
  if (aimCore) {
    try { keys.push(aimCore.getIdentity().publicKey); } catch { /* no identity: nothing to add */ }
  }
  return keys;
}

/**
 * Replace any trailing signcrypt block with a fresh one over the content.
 * Returns undefined when nothing was written: the file already verifies, or it
 * already carries a matching hash pin and there is no identity to sign with.
 */
export function appendSignatureBlock(
  filePath: string,
  aimCore?: AIMCore,
  trustedSigners: readonly string[] = [],
): AppliedBlock | undefined {
  const content = fs.readFileSync(filePath, 'utf-8');

  const verdict = verifySigncryptSignature(content, trustedSignersWith(trustedSigners, aimCore));
  if (verdict.signed) return undefined;

  const block = signatureBlockOver(stripSigncryptBlock(content), aimCore);

  // A pin over the current content is all an unsigned run can write;
  // rewriting it would only move its timestamp.
  if (!block.signer && verdict.reason === 'unverified') return undefined;

  fs.writeFileSync(filePath, block.content, 'utf-8');
  return { hash: block.hash, signer: block.signer };
}

/** `body` with a signcrypt block over it: signed when `aimCore` has an identity, else a hash pin. */
function signatureBlockOver(body: string, aimCore?: AIMCore): AppliedBlock & { content: string } {
  const hash = sha256Hex(body);
  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + MAX_HEARTBEAT_AGE_SECONDS * 1000).toISOString();

  let signatureHex = 'unsigned';
  let signer: string | undefined;

  if (aimCore) {
    try {
      const identity = aimCore.getIdentity();
      const sig = aimCore.sign(signcryptSignedBytes(hash, now, expiresAt));
      signatureHex = Buffer.from(sig).toString('hex');
      signer = identity.publicKey;
    } catch {
      // No identity available — still add hash pin
    }
  }

  const block = buildSigncryptBlock({
    hash, signatureHex, signerKey: signer ?? 'none', signedAt: now, expiresAt,
  });
  return { hash, signer, content: body + block };
}

function saveSignatureRecord(agentDir: string, record: SignatureRecord): void {
  const sigDir = path.join(agentDir, SIGNATURE_DIR);
  fs.mkdirSync(sigDir, { recursive: true });

  const sigFile = path.join(sigDir, SIGNATURES_FILE);
  let records: SignatureRecord[] = [];

  if (fs.existsSync(sigFile)) {
    try {
      // The file sits in the tree: whatever it holds that is not a list of
      // records is no record, and never stops the write of this one.
      const stored: unknown = JSON.parse(fs.readFileSync(sigFile, 'utf-8'));
      records = Array.isArray(stored) ? stored.filter((r) => r !== null && typeof r === 'object') : [];
    } catch {
      records = [];
    }
  }

  // Replace existing record for same target
  records = records.filter((r) => r.target !== record.target);
  records.push(record);

  fs.writeFileSync(sigFile, JSON.stringify(records, null, 2), 'utf-8');
}

// --- Plugin Implementation ---

export const metadata: PluginMetadata = {
  packageName: 'hackmyagent',
  displayName: 'File Signing',
  description: 'Sign skill and heartbeat files with Ed25519 to verify authorship and detect tampering',
  version: VERSION,
  findings: ['SKILL-001', 'HEARTBEAT-002', 'HEARTBEAT-003', 'SUPPLY-004'],
  scoreImprovement: 8,
};

export class SignCryptPlugin implements OpenA2APlugin {
  readonly metadata = metadata;
  private aimCore?: AIMCore;
  private store?: ProjectStore;
  private config: SignCryptConfig = {};

  async init(options?: PluginInitOptions): Promise<void> {
    this.aimCore = options?.aimCore;
    this.store = options?.store;
    this.config = (options?.config as SignCryptConfig) ?? {};
  }

  private trustedSigners(agentDir: string): string[] {
    return trustedSignersWith(trustedSignersFor(agentDir), this.aimCore);
  }

  async scan(agentDir: string): Promise<Finding[]> {
    const findings: Finding[] = [];

    const trusted = this.trustedSigners(agentDir);
    findings.push(...scanSkillFiles(agentDir, trusted));
    findings.push(...scanHeartbeatFiles(agentDir, trusted));
    // Only with an identity: the field changes the bytes a signature covers,
    // so the file has to be signed again in the same write.
    const ownSigner = this.ownSigner(agentDir);
    if (ownSigner || this.config.previewWithIdentity) {
      // One at a time: a list spread into a call is limited in length.
      for (const finding of scanInstalledHashes(agentDir)) findings.push(finding);
    }

    if (this.aimCore) {
      this.aimCore.logEvent({
        plugin: 'signcrypt',
        action: 'scan.complete',
        target: agentDir,
        result: findings.length > 0 ? 'denied' : 'allowed',
        metadata: { findingsCount: findings.length },
      });
    }

    return findings;
  }

  async fix(agentDir: string, options?: FixOptions): Promise<Remediation[]> {
    const remediations: Remediation[] = [];
    const findings = await this.scan(agentDir);

    if (!fixAllowedByPolicy(this.aimCore, 'signcrypt', agentDir)) return [];

    // The skill files this plugin signs whether or not the field is written.
    const unsigned = (filePath: string) => findings.some((f) => f.id === 'SKILL-001' && f.autoFixable && f.filePath === filePath);

    // Each file the installed_hash write was declined for, with the reason.
    // The caller is told when the run ends, with what the run did to the file
    // all the same: a file named as left as it is is one no step here wrote.
    const declined: Array<[filePath: string, reason: string]> = [];
    const judging: FixOptions = {
      ...options,
      onNotWritten: (filePath, reason) => { declined.push([filePath, reason]); },
    };
    const tellDeclined = (written: ReadonlyMap<string, OtherWrite>) => {
      for (const [filePath, reason] of declined) options?.onNotWritten?.(filePath, reason, written.get(filePath));
    };

    if (options?.dryRun) {
      const previews = findings
        .filter((f) => f.autoFixable)
        // A file the field would not be written into is named with the reason, as the run names it.
        .filter((f) => f.id !== 'SUPPLY-004' || !f.filePath
          || this.judgeInstalledHashWrite(agentDir, f.filePath, unsigned(f.filePath), judging) !== undefined)
        .map((f) => ({
          findingId: f.id,
          description: f.id === 'SUPPLY-004'
            ? `Would write installed_hash to ${f.filePath} and sign it`
            : `Would sign: ${f.filePath}`,
          filesModified: f.filePath ? [f.filePath] : [],
          rollbackAvailable: false,
        }));
      // The files this preview says the run would sign, from the preview itself.
      const wouldSign = new Map<string, OtherWrite>();
      for (const preview of previews) {
        if (preview.findingId !== 'SUPPLY-004') for (const filePath of preview.filesModified) wouldSign.set(filePath, 'signed');
      }
      tellDeclined(wouldSign);
      return previews;
    }

    // installed_hash first, field and signature in one write. A file signed here
    // verifies, so the loop below leaves it as it is.
    for (const finding of findings) {
      if (finding.id !== 'SUPPLY-004' || !finding.filePath || !finding.autoFixable) continue;
      remediations.push(...this.writeInstalledHash(agentDir, finding.filePath, unsigned(finding.filePath), judging));
    }

    // The files the loop below wrote, each with what it wrote.
    const signedHere = new Map<string, OtherWrite>();
    for (const finding of findings) {
      if (!finding.filePath || !finding.autoFixable || finding.id === 'SUPPLY-004') continue;

      const fullPath = path.join(agentDir, finding.filePath);
      if (!computeFileHash(fullPath)) continue; // Skip missing, too-large, or non-regular files
      const applied = appendSignatureBlock(fullPath, this.aimCore, this.trustedSigners(agentDir));
      if (!applied) continue;
      signedHere.set(finding.filePath, applied.signer ? 'signed' : 'hash-pinned');

      const now = new Date().toISOString();
      saveSignatureRecord(agentDir, {
        target: finding.filePath,
        hash: `sha256:${applied.hash}`,
        signature: applied.signer ? 'applied' : 'unsigned',
        signerPublicKey: applied.signer ?? 'none',
        signedAt: now,
        expiresAt: new Date(Date.now() + MAX_HEARTBEAT_AGE_SECONDS * 1000).toISOString(),
      });

      remediations.push({
        findingId: finding.id,
        description: applied.signer
          ? `Signed ${finding.filePath} with SHA-256 hash pin and Ed25519 signature`
          : `Pinned the SHA-256 hash of ${finding.filePath}; not signed, no identity to sign with`,
        // Both files this iteration wrote: the signed file and the record of it.
        filesModified: [finding.filePath, path.join(SIGNATURE_DIR, SIGNATURES_FILE)],
        rollbackAvailable: false,
      });
    }
    tellDeclined(signedHere);

    if (this.aimCore && remediations.length > 0) {
      this.aimCore.logEvent({
        plugin: 'signcrypt',
        action: 'fix.applied',
        target: agentDir,
        result: 'allowed',
        metadata: { signedFiles: new Set(remediations.map((r) => r.filesModified[0])).size },
      });

      this.aimCore.setTrustHints({ configSigned: true });
    }

    // Files signed without an identity: say where one would come from. The
    // identity lives in the user store (#534), so the check resolves through
    // the same contract the writer uses — a probe of the old in-tree path
    // would tell every user with an out-of-tree identity to create one forever.
    if (!this.aimCore && remediations.length > 0) {
      // Resolving can refuse (store would sit inside the target); a tip is
      // not worth failing the plugin over, so that case reads as "no identity".
      let store: ProjectStore | undefined = this.store;
      if (!store) { try { store = resolveProjectStore(agentDir); } catch { store = undefined; } }
      const hasIdentity = store ? fs.existsSync(store.identityPath) : false;
      remediations.push({
        findingId: 'SIGN-TIP',
        description: hasIdentity
          ? `Files signed with hash pins only. An identity for this project exists at ${store!.identityPath}; ` +
            'run with --with-aim to sign with it.'
          : 'Files signed with hash pins only (no cryptographic identity). ' +
            'Run with --with-aim to create an Ed25519 identity, stored outside the project, for automatic ' +
            'signature management and audit logging.',
        filesModified: [],
        rollbackAvailable: false,
      });
    }

    return remediations;
  }

  /**
   * The bytes of one skill file and the content `fix` writes over them, before
   * signing. Undefined where the field is not written: `options.onNotWritten`
   * has then been told the file and what to change by hand, or
   * `options.onWriteFailed` that the file could not be opened.
   */
  private judgeInstalledHashWrite(
    agentDir: string,
    relativePath: string,
    alsoUnsigned: boolean,
    options?: FixOptions,
  ): { body: string } | undefined {
    const fullPath = path.join(agentDir, relativePath);
    let before: Buffer;
    try {
      before = fs.readFileSync(fullPath);
    } catch (err) {
      options?.onWriteFailed?.(relativePath, errorText(err), 'filesystem');
      return undefined;
    }
    // Judged on the bytes read here: the file may have changed since the scan listed it.
    const write = installedHashWrite(
      before.toString('utf-8'), fullPath, this.trustedSigners(agentDir), this.ownSigner(agentDir),
      !alsoUnsigned && skillIsPinned(agentDir, relativePath),
    );
    if ('reason' in write) {
      options?.onNotWritten?.(relativePath, write.reason);
      return undefined;
    }
    return { body: write.body };
  }

  /** Write a missing `installed_hash` into one skill file and sign the result. */
  private writeInstalledHash(
    agentDir: string,
    relativePath: string,
    alsoUnsigned: boolean,
    options?: FixOptions,
  ): Remediation[] {
    const fullPath = path.join(agentDir, relativePath);
    let hash: string;
    let signer: string;
    const judged = this.judgeInstalledHashWrite(agentDir, relativePath, alsoUnsigned, options);
    if (!judged) return [];
    try {
      const signed = signatureBlockOver(judged.body, this.aimCore);
      if (!signed.signer) return []; // The identity did not sign: the field is not written.
      ({ hash, signer } = { hash: signed.hash, signer: signed.signer });
      fs.writeFileSync(fullPath, signed.content, 'utf-8');
    } catch (err) {
      options?.onWriteFailed?.(relativePath, errorText(err), 'filesystem');
      return [];
    }

    const now = Date.now();
    saveSignatureRecord(agentDir, {
      target: relativePath,
      hash: `sha256:${hash}`,
      signature: 'applied',
      signerPublicKey: signer,
      signedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + MAX_HEARTBEAT_AGE_SECONDS * 1000).toISOString(),
    });

    const remediation = {
      filesModified: [relativePath, path.join(SIGNATURE_DIR, SIGNATURES_FILE)],
      rollbackAvailable: false,
      resolved: [{ filePath: relativePath }],
    };
    return [
      {
        findingId: 'SUPPLY-004',
        description: `Wrote installed_hash to ${relativePath} and signed it`,
        ...remediation,
      },
      ...(alsoUnsigned
        ? [{ findingId: 'SKILL-001', description: `Signed ${relativePath} with SHA-256 hash pin and Ed25519 signature`, ...remediation }]
        : []),
    ];
  }

  /** The base64 key this run signs with, or would sign with; undefined without an identity. */
  private ownSigner(agentDir: string): string | undefined {
    try {
      if (this.aimCore) return this.aimCore.getIdentity().publicKey;
      if (!this.config.previewWithIdentity) return undefined;
      return storedIdentityPublicKey((this.store ?? resolveProjectStore(agentDir)).identityPath);
    } catch {
      return undefined;
    }
  }

  async status(): Promise<PluginStatus> {
    return {
      name: metadata.displayName,
      version: metadata.version,
      active: false,
      findingsCount: 0,
    };
  }

  async uninstall(agentDir: string): Promise<void> {
    const sigDir = path.join(agentDir, SIGNATURE_DIR);
    if (fs.existsSync(sigDir)) {
      fs.rmSync(sigDir, { recursive: true, force: true });
    }
  }
}

export function createPlugin(): SignCryptPlugin {
  return new SignCryptPlugin();
}
