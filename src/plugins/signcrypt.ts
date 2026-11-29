export const VERSION = '0.1.0';

import type {
  OpenA2APlugin,
  PluginMetadata,
  PluginStatus,
  Finding,
  Remediation,
  FixOptions,
  PluginInitOptions,
} from './core';
import { fixAllowedByPolicy } from './core';
import type { AIMCore } from '@opena2a/aim-core';
import { resolveProjectStore, type ProjectStore } from '../store/project-store';
import {
  buildSigncryptBlock,
  sha256Hex,
  stripSigncryptBlock,
  verifySigncryptSignature,
} from './signcrypt-block';
import { readInstalledHash, withInstalledHash } from './installed-hash';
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
}

// --- Constants ---

const SIGNATURE_DIR = '.opena2a/signcrypt';
const SIGNATURES_FILE = 'signatures.json';
const MAX_HEARTBEAT_AGE_SECONDS = 604800; // 7 days
const MAX_SCAN_DEPTH = 5;

// --- Scan helpers ---

function findFiles(dir: string, pattern: RegExp, depth: number = 0): string[] {
  if (depth > MAX_SCAN_DEPTH) return [];

  const results: string[] = [];
  try {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === 'node_modules' || entry.name === '.git') continue;

      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        results.push(...findFiles(fullPath, pattern, depth + 1));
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
function checkForSignature(content: string): boolean {
  return verifySigncryptSignature(content).signed;
}

function checkForHashPin(content: string): boolean {
  return (
    content.includes('pinned_hash:') ||
    content.includes('sha256:') ||
    content.includes('hash:')
  );
}

function scanSkillFiles(agentDir: string): Finding[] {
  const findings: Finding[] = [];

  // Check root SKILL.md
  const rootSkill = path.join(agentDir, 'SKILL.md');
  if (fs.existsSync(rootSkill)) {
    const content = fs.readFileSync(rootSkill, 'utf-8');
    if (!checkForSignature(content)) {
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
    if (!checkForSignature(content)) {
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

function scanHeartbeatFiles(agentDir: string): Finding[] {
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
    if (!checkForSignature(content)) {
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
 * SUPPLY-004: every skill file whose frontmatter lacks a verifying
 * `installed_hash`. The same files the static scanner reads for SUPPLY-004
 * (`SKILL.md` and `*.skill.md` at any depth), judged by the same reader.
 *
 * Only a missing field is written. A value that no longer matches is the
 * drift the field exists to show, and a file signed under another key would
 * lose that signature on rewrite; both are reported and left as they are.
 */
function scanInstalledHashes(agentDir: string, ownSigner: string | undefined): Finding[] {
  const findings: Finding[] = [];
  for (const file of findFiles(agentDir, /^SKILL\.md$|\.skill\.md$/)) {
    let content: string;
    try {
      // A link is not written through: the file it names may sit outside the tree.
      if (!fs.lstatSync(file).isFile()) continue;
      content = fs.readFileSync(file, 'utf-8');
    } catch {
      continue;
    }
    const verdict = readInstalledHash(content);
    if (verdict.state === 'match') continue;
    const relativePath = path.relative(agentDir, file);
    const signature = verifySigncryptSignature(content);
    const foreign = signature.signed && signature.signer !== ownSigner;
    let description: string;
    if (verdict.state !== 'missing') {
      description = `${relativePath}: installed_hash is ${verdict.state === 'mismatch' ? 'not the hash of the file' : verdict.state === 'duplicate' ? 'given more than once' : 'not sha256:<64 hex>'}. ` +
        'Review the skill for changes, then delete the installed_hash line and run fix-all --with-aim again.';
    } else if (foreign) {
      description = `${relativePath} has no installed_hash and is signed under another key (${signature.signer}); ` +
        'writing the field would remove that signature, so it was left as it is.';
    } else {
      description = `${relativePath} has no installed_hash. Write one to detect changes made after install.`;
    }
    findings.push({
      id: 'SUPPLY-004',
      title: 'No installed_hash',
      description,
      severity: 'medium',
      filePath: relativePath,
      autoFixable: verdict.state === 'missing' && !foreign,
    });
  }
  return findings;
}

// --- Fix helpers ---

const MAX_FILE_SIZE = 50 * 1024 * 1024; // 50MB limit for hash computation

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

/**
 * Replace any trailing signcrypt block with a fresh one over the content.
 * Returns undefined when nothing was written: the file already verifies, or it
 * already carries a matching hash pin and there is no identity to sign with.
 */
export function appendSignatureBlock(filePath: string, aimCore?: AIMCore): AppliedBlock | undefined {
  const content = fs.readFileSync(filePath, 'utf-8');

  const verdict = verifySigncryptSignature(content);
  if (verdict.signed) return undefined;

  const body = stripSigncryptBlock(content);
  const hash = sha256Hex(body);
  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + MAX_HEARTBEAT_AGE_SECONDS * 1000).toISOString();

  let signatureHex = 'unsigned';
  let signer: string | undefined;

  if (aimCore) {
    try {
      const identity = aimCore.getIdentity();
      const data = Buffer.from(hash, 'hex');
      const sig = aimCore.sign(data);
      signatureHex = Buffer.from(sig).toString('hex');
      signer = identity.publicKey;
    } catch {
      // No identity available — still add hash pin
    }
  }

  // A pin over the current content is all an unsigned run can write;
  // rewriting it would only move its timestamp.
  if (!signer && verdict.reason === 'unverified') return undefined;

  const block = buildSigncryptBlock({
    hash, signatureHex, signerKey: signer ?? 'none', signedAt: now, expiresAt,
  });
  fs.writeFileSync(filePath, body + block, 'utf-8');
  return { hash, signer };
}

function saveSignatureRecord(agentDir: string, record: SignatureRecord): void {
  const sigDir = path.join(agentDir, SIGNATURE_DIR);
  fs.mkdirSync(sigDir, { recursive: true });

  const sigFile = path.join(sigDir, SIGNATURES_FILE);
  let records: SignatureRecord[] = [];

  if (fs.existsSync(sigFile)) {
    try {
      records = JSON.parse(fs.readFileSync(sigFile, 'utf-8'));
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

  async scan(agentDir: string): Promise<Finding[]> {
    const findings: Finding[] = [];

    findings.push(...scanSkillFiles(agentDir));
    findings.push(...scanHeartbeatFiles(agentDir));
    // Written only with an identity: the field changes the bytes a signature
    // covers, so the file has to be signed again in the same run.
    const ownSigner = this.ownSigner();
    if (ownSigner) findings.push(...scanInstalledHashes(agentDir, ownSigner));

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

    if (options?.dryRun) {
      return findings
        .filter((f) => f.autoFixable)
        .map((f) => ({
          findingId: f.id,
          description: `Would sign: ${f.filePath}`,
          filesModified: f.filePath ? [f.filePath] : [],
          rollbackAvailable: false,
        }));
    }

    // installed_hash first, so the signature below covers the field. A file
    // that already verified has no SKILL-001 finding to sign it again, so it
    // is signed here, under the same identity.
    const toSign = findings.filter((f) => f.id !== 'SUPPLY-004');
    for (const finding of findings) {
      if (finding.id !== 'SUPPLY-004' || !finding.filePath || !finding.autoFixable) continue;
      const fullPath = path.join(agentDir, finding.filePath);
      if (!computeFileHash(fullPath)) continue;
      const before = fs.readFileSync(fullPath, 'utf-8');
      fs.writeFileSync(fullPath, withInstalledHash(before), 'utf-8');
      remediations.push({
        findingId: 'SUPPLY-004',
        description: `Wrote installed_hash to ${finding.filePath}`,
        filesModified: [finding.filePath],
        rollbackAvailable: false,
      });
      if (!toSign.some((f) => f.filePath === finding.filePath)) {
        toSign.push(finding);
      }
    }

    for (const finding of toSign) {
      if (!finding.filePath || !finding.autoFixable) continue;

      const fullPath = path.join(agentDir, finding.filePath);
      if (!computeFileHash(fullPath)) continue; // Skip missing, too-large, or non-regular files
      const applied = appendSignatureBlock(fullPath, this.aimCore);
      if (!applied) continue;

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

    if (this.aimCore && remediations.length > 0) {
      this.aimCore.logEvent({
        plugin: 'signcrypt',
        action: 'fix.applied',
        target: agentDir,
        result: 'allowed',
        metadata: { signedFiles: remediations.length },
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

  /** The base64 key this run signs with, or undefined without an identity. */
  private ownSigner(): string | undefined {
    if (!this.aimCore) return undefined;
    try {
      return this.aimCore.getIdentity().publicKey;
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
