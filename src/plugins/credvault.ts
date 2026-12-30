export const VERSION = '0.1.0';

import { CLAUDE_INSTRUCTION_FILE, VSCODE_PROJECT_MCP_FILE, CLAUDE_SETTINGS_FILE } from '../assistants';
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
import * as fs from 'fs';
import * as path from 'path';
import { ROOT_MCP_CONFIG_FILES } from '../hardening/root-mcp-config-files';
import { resolveInsideTree, describeResolveRefusal } from '../hardening/contain';

// --- Credential patterns (aligned with hackmyagent-core CRED-001) ---
// Catalog is exported for introspection by the lockstep test against
// `@opena2a/credential-patterns` — no runtime consumer outside this file.

export interface CredentialPattern {
  name: string;
  regex: RegExp;
}

export const CREDENTIAL_PATTERNS: CredentialPattern[] = [
  { name: 'Anthropic API Key', regex: /sk-ant-api\d{2}-[a-zA-Z0-9_-]{20,}/ },
  { name: 'OpenAI API Key (project)', regex: /sk-proj-[a-zA-Z0-9]{20,}/ },
  { name: 'OpenAI API Key (legacy)', regex: /sk-[a-zA-Z0-9]{48,}/ },
  { name: 'AWS Access Key', regex: /AKIA[0-9A-Z]{16}/ },
  { name: 'GitHub Token (fine-grained)', regex: /ghp_[a-zA-Z0-9]{36}/ },
  { name: 'GitHub PAT (new)', regex: /github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}/ },
  { name: 'Slack Token', regex: /xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}/ },
  { name: 'Google API Key', regex: /AIza[0-9A-Za-z_-]{35}/ },
  { name: 'Stripe Live Key', regex: /sk_live_[0-9a-zA-Z]{24,}/ },
  { name: 'SendGrid Key', regex: /SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/ },
];

// The root MCP config spellings come from the scanner's own list (#637), so
// a credential in `.mcp.json` is read as one in `mcp.json` is.
const CONFIG_FILES: readonly string[] = [
  'config.json', 'config.yaml', 'config.yml',
  '.env', '.env.local',
  'package.json', ...ROOT_MCP_CONFIG_FILES,
  CLAUDE_INSTRUCTION_FILE,
  '.openclaw/config.json', '.moltbot/config.json',
  'openclaw.json', 'moltbot.json',
  '.curse/mcp.json', VSCODE_PROJECT_MCP_FILE,
  CLAUDE_SETTINGS_FILE,
];

const KEY_FILE_EXTENSIONS = ['.key', '.pem', '.p12', '.pfx'];

/**
 * Source extensions this plugin reads for CRED-005.
 *
 * Character for character the list `artifact-parser.ts` classifies as
 * `source_code`, and deliberately so: #477 was not a disagreement about which
 * credential SHAPES count — the catalog above already carries the ones `secure`
 * reports — it was a disagreement about which FILES get opened. `fix-all` read
 * fourteen fixed config paths, so a `.py` or `.ts` holding an API key was
 * "Credential Protection [+] No issues found" at exit 0 while `secure` exited 1
 * with a CRITICAL on the same tree. Reading the same population is what makes
 * the two verdicts comparable; keep this list in step with that one.
 */
const SOURCE_EXTENSIONS = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.pyi', '.go', '.rs', '.java', '.rb',
]);

/** Directories a source sweep never descends into. */
const SKIPPED_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', 'coverage', '.next', '.nuxt',
  'vendor', '__pycache__', '.venv', 'venv', 'target', '.tox', '.mypy_cache',
  '.hackmyagent-backup', '.opena2a',
]);

/** Bounds on the sweep, so a large tree cannot turn `fix-all` into a full crawl. */
const SOURCE_SWEEP_MAX_DEPTH = 8;
const SOURCE_SWEEP_MAX_FILES = 2000;

// --- Types ---

export interface SecretEntry {
  path: string;
  allowedSkills: string[];
  backend: 'local' | 'env';
}

// A credential store was created here until #431: an AES key written
// beside a ciphertext that, in every shipped version, encrypted the literal
// `{}` — nothing ever wrote an entry or read one back. A key that protects
// nothing is liability without benefit, and it sat ungitignored in the tree
// this plugin was asked to make safer. `fix-all` removes the credential from
// the config file and stores it nowhere; the user recovers the value from
// the provider or from history, and the output says so.

// --- Scan helpers ---

/** A whole value that only names another variable: `${OPENAI_API_KEY}` or `$OPENAI_API_KEY`. */
const ENV_VAR_REFERENCE = /^\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)$/;

/**
 * The value side of a `.env` line: the text after the first `=`, surrounding
 * quotes removed, and an unquoted ` # comment` dropped. A `#` with no space
 * before it stays in the value, so `PASSWORD=abc#123` is still read as a value.
 */
function envLineValue(line: string): string {
  const raw = line.slice(line.indexOf('=') + 1);
  const quoted = /^\s*(["'])(.*?)\1\s*(?:#.*)?$/.exec(raw);
  if (quoted) return quoted[2].trim();
  return raw.replace(/\s+#.*$/, '').trim();
}

function scanFileForCredentials(filePath: string, agentDir: string): Finding[] {
  const findings: Finding[] = [];
  const maxSize = 10 * 1024 * 1024; // 10MB

  try {
    const stat = fs.statSync(filePath);
    if (stat.size > maxSize) return findings;
  } catch {
    return findings;
  }

  let content: string;
  try {
    content = fs.readFileSync(filePath, 'utf-8');
  } catch {
    return findings;
  }

  const relativePath = path.relative(agentDir, filePath);
  const lines = content.split('\n');

  // Sensitive key names in .env files — flag even if the value doesn't match
  // a known format (the key NAME reveals it's a credential)
  const isEnvFile = relativePath.startsWith('.env') || relativePath.endsWith('.env');
  const ENV_KEY_PATTERNS = /^(.*(?:API_KEY|SECRET_KEY|ACCESS_KEY|AUTH_TOKEN|PASSWORD|PRIVATE_KEY|CLIENT_SECRET|DATABASE_URL|MONGO_URI|REDIS_URL|JWT_SECRET|ENCRYPTION_KEY))\s*=/i;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length > 4096) continue; // Skip long lines to prevent ReDoS
    if (line.trimStart().startsWith('#')) continue; // Skip comments

    let found = false;
    for (const pattern of CREDENTIAL_PATTERNS) {
      if (pattern.regex.test(line)) {
        findings.push({
          id: 'CRED-001',
          title: `Exposed ${pattern.name}`,
          description: `${pattern.name} found in ${relativePath} at line ${i + 1}. Move to environment variable or secrets manager.`,
          severity: 'critical',
          filePath: relativePath,
          line: i + 1,
          oasbControl: '1.1',
          autoFixable: true,
        });
        found = true;
        break; // One finding per line
      }
    }

    // For .env files, also flag by key name even if value format is unknown.
    // The name says the line is meant to hold a credential; only the value
    // says whether one is there (#539). An empty assignment holds nothing, and
    // a bare variable reference is the fix this finding recommends.
    if (!found && isEnvFile) {
      const keyMatch = line.match(ENV_KEY_PATTERNS);
      const value = keyMatch ? envLineValue(line) : '';
      if (keyMatch && value !== '' && !ENV_VAR_REFERENCE.test(value)) {
        const keyName = keyMatch[1].trim();
        findings.push({
          id: 'CRED-001',
          title: `Hardcoded credential: ${keyName}`,
          description: `${keyName} found in ${relativePath} at line ${i + 1}. Use a secrets manager or environment variable injection instead of hardcoding values.`,
          severity: 'high',
          filePath: relativePath,
          line: i + 1,
          oasbControl: '1.1',
          autoFixable: true,
        });
      }
    }
  }

  return findings;
}

/**
 * Collect source files under `agentDir`, breadth-bounded and depth-bounded.
 * Unreadable directories are skipped rather than raised: this sweep widens what
 * the plugin can see and must not be able to fail a run that used to work.
 */
function collectSourceFiles(agentDir: string): string[] {
  const out: string[] = [];
  const queue: Array<{ dir: string; depth: number }> = [{ dir: agentDir, depth: 0 }];

  while (queue.length > 0 && out.length < SOURCE_SWEEP_MAX_FILES) {
    const { dir, depth } = queue.shift()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (out.length >= SOURCE_SWEEP_MAX_FILES) break;
      const full = path.join(dir, entry.name);
      // Symlinks are not followed: a link out of the tree would report a
      // finding against a path the user did not ask this command to scan.
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (SKIPPED_DIRS.has(entry.name)) continue;
        if (depth + 1 <= SOURCE_SWEEP_MAX_DEPTH) queue.push({ dir: full, depth: depth + 1 });
        continue;
      }
      if (!entry.isFile()) continue;
      if (!SOURCE_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) continue;
      // Already read, by name, in the config-file pass above. Reporting it
      // twice would inflate the count without naming a second credential.
      if (CONFIG_FILES.includes(path.relative(agentDir, full))) continue;
      out.push(full);
    }
  }

  return out;
}

/**
 * CRED-005 — a hardcoded credential in an ordinary source file (#477).
 *
 * NOT auto-fixable, and that is a statement about this plugin rather than about
 * the credential: `fix()` rewrites the fourteen config paths and nothing else,
 * so marking these fixable would print a remedy that never runs and would clear
 * the finding out of `remainingFindings` — the list the exit code reads. The
 * finding names the file and the line; rotating the key is the user's move.
 */
function scanSourceFilesForCredentials(agentDir: string): Finding[] {
  const findings: Finding[] = [];
  const maxSize = 10 * 1024 * 1024;
  // A pattern QUOTED in source is not a key. Config files hold values; source
  // files legitimately hold the shapes a scanner matches with, which is why
  // this guard is on this arm and not on the config-file one above.
  const regexContextMarker = /\\d|\\w|\\s|\[a-z|\[A-Z|\[0-9|\{\d+,/;
  const placeholderMarker = /FAKE|EXAMPLE|PLACEHOLDER|DUMMY|YOUR_?KEY|YOUR_?TOKEN|REPLACE_ME|INSERT_HERE/i;

  for (const filePath of collectSourceFiles(agentDir)) {
    try {
      if (fs.statSync(filePath).size > maxSize) continue;
    } catch {
      continue;
    }

    let content: string;
    try {
      content = fs.readFileSync(filePath, 'utf-8');
    } catch {
      continue;
    }

    const relativePath = path.relative(agentDir, filePath);
    const lines = content.split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.length > 4096) continue; // Same ReDoS bound as the config pass.
      for (const pattern of CREDENTIAL_PATTERNS) {
        const m = pattern.regex.exec(line);
        if (!m) continue;
        // `continue`, not `break`: a filtered match from one pattern must not
        // hide a real key another pattern finds on the same line.
        if (regexContextMarker.test(m[0]) || placeholderMarker.test(m[0])) continue;
        findings.push({
          id: 'CRED-005',
          title: `Exposed ${pattern.name} in source`,
          description:
            `${pattern.name} found in ${relativePath} at line ${i + 1}. ` +
            'Rotate the credential, then read it from the environment or a secrets manager. ' +
            'fix-all does not rewrite source files.',
          severity: 'critical',
          filePath: relativePath,
          line: i + 1,
          oasbControl: '1.1',
          autoFixable: false,
        });
        break; // One finding per line, as the config pass does.
      }
    }
  }

  return findings;
}

function scanForKeyFiles(agentDir: string): Finding[] {
  const findings: Finding[] = [];

  try {
    const entries = fs.readdirSync(agentDir);
    for (const entry of entries) {
      const ext = path.extname(entry).toLowerCase();
      if (KEY_FILE_EXTENSIONS.includes(ext)) {
        findings.push({
          id: 'CRED-002',
          title: 'Private key file in project root',
          description: `Private key file "${entry}" found in project root. Move to a secure location outside the project.`,
          severity: 'high',
          filePath: entry,
          autoFixable: false,
        });
      }
    }
  } catch {
    // Directory not readable
  }

  return findings;
}

function scanForJwtSecrets(agentDir: string): Finding[] {
  const findings: Finding[] = [];
  const configFiles = ['config.json', 'config.yaml', 'config.yml', '.openclaw/config.json', '.moltbot/config.json'];

  for (const file of configFiles) {
    const filePath = path.join(agentDir, file);
    if (!fs.existsSync(filePath)) continue;

    try {
      const content = fs.readFileSync(filePath, 'utf-8');
      // Look for JWT secret patterns
      if (/jwt[_-]?secret/i.test(content) || /token[_-]?secret/i.test(content)) {
        findings.push({
          id: 'CRED-004',
          title: 'JWT secret in configuration',
          description: `JWT or token secret found in ${file}. Move to environment variable.`,
          severity: 'critical',
          filePath: file,
          autoFixable: true,
        });
      }
    } catch {
      // File not readable
    }
  }

  return findings;
}

// --- Fix helpers ---

/** The reason a write failed, in words, with its error code when it has one. */
function writeFailureReason(err: unknown): string {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  const message = err instanceof Error ? err.message : String(err);
  return code && !message.startsWith(code) ? `${code}: ${message}` : message;
}

/**
 * Where a write to `filePath` lands, or null when it must not be made.
 *
 * Two questions, in this order, on every route:
 *
 *   1. Does it stay inside `agentDir`? The names this plugin writes are fixed,
 *      but a directory above one, or the file itself, can be a link. A link
 *      that stays inside is followed to the file it names, and that file is
 *      the one written: renaming a temporary file over the link would leave a
 *      regular file where the link was. A link that leaves the directory, or
 *      points at nothing, is not written through. Asked whether or not the
 *      caller keeps a backup, by the rule `rollback` restores under.
 *   2. Does the caller allow it? A caller that keeps a backup
 *      (`options.beforeWrite`) is asked about the resolved path, and answers
 *      with a reason when it holds no copy to roll back to. A guard that
 *      throws has proven nothing, so it refuses too.
 *
 * A refusal is passed to `options.onWriteFailed` under the path as this
 * plugin names it, so the finding reported against that name stays
 * outstanding.
 */
async function writeDestination(filePath: string, agentDir: string, options?: FixOptions): Promise<string | null> {
  let destination: string;
  try {
    const rootReal = await fs.promises.realpath(agentDir);
    const contained = await resolveInsideTree(rootReal, path.relative(agentDir, filePath), { followLeafLink: true });
    if (!contained.ok) {
      options?.onWriteFailed?.(filePath, `left as it is: ${describeResolveRefusal(contained.cause)}`, 'uncontained');
      return null;
    }
    // Decided on resolved paths, handed back in the caller's spelling of the
    // directory, so the caller's backup and this write name one file.
    destination = path.join(agentDir, path.relative(rootReal, contained.path));
  } catch (err) {
    options?.onWriteFailed?.(
      filePath,
      `left as it is: the directory being fixed could not be resolved (${writeFailureReason(err)})`,
      'uncontained',
    );
    return null;
  }

  if (!options?.beforeWrite) return destination;
  let refusal: string | null;
  try {
    refusal = await options.beforeWrite(destination);
  } catch (err) {
    refusal = `no backup copy could be made (${writeFailureReason(err)})`;
  }
  if (refusal === null) return destination;
  options.onWriteFailed?.(filePath, refusal, 'refused');
  return null;
}

/**
 * Replace the first match of each credential shape in `filePath` with a
 * variable reference: one key of a kind for each write.
 * Returns the relative path when the file was written. A write that fails, or
 * that `options.beforeWrite` refuses, is passed to `options.onWriteFailed`
 * with its reason, and the file is left as it was, so its findings stay
 * outstanding.
 */
async function fixCredentialsInFile(
  filePath: string,
  agentDir: string,
  options?: FixOptions,
  destinations?: Set<string>,
): Promise<string[]> {
  const modified: string[] = [];

  let content: string;
  try {
    content = fs.readFileSync(filePath, 'utf-8');
  } catch {
    // Not readable: the scan could not read it either, so it holds no finding.
    return modified;
  }

  let changed = false;

  for (const pattern of CREDENTIAL_PATTERNS) {
    if (pattern.regex.test(content)) {
      // Generate env var name from the credential type
      const envName = pattern.name
        .toUpperCase()
        .replace(/[^A-Z0-9]/g, '_')
        .replace(/_+/g, '_');

      content = content.replace(pattern.regex, `\${${envName}}`);
      changed = true;
    }
  }

  if (!changed) return modified;

  // Asked only for a file this run is about to change, so a backup holds no
  // copy of a file that stays as it is.
  const destination = await writeDestination(filePath, agentDir, options);
  if (destination === null) return modified;

  // Atomic write: write to temp file then rename to prevent corruption on
  // crash. Beside the file itself, never beside a link to it, so the rename
  // replaces the file and a link stays a link.
  const tmpPath = destination + '.tmp.' + process.pid;
  try {
    fs.writeFileSync(tmpPath, content, 'utf-8');
    fs.renameSync(tmpPath, destination);
    modified.push(path.relative(agentDir, filePath));
    destinations?.add(destination);
  } catch (err) {
    // Not written. Said so, rather than leaving the user an ordinary
    // outstanding finding with no sign the fix was tried and refused.
    try { fs.rmSync(tmpPath, { force: true }); } catch { /* nothing to remove */ }
    options?.onWriteFailed?.(filePath, writeFailureReason(err), 'filesystem');
  }

  return modified;
}

/**
 * The CRED-001 findings among `before` that a rescan of `relPath` no longer
 * shows on their line. A fix replaces a value within its line, so line numbers
 * do not move; a line that still holds a finding of any title is not fixed.
 */
function resolvedInFile(agentDir: string, relPath: string, before: Finding[]): Finding[] {
  const still = new Set(
    scanFileForCredentials(path.join(agentDir, relPath), agentDir).map((f) => f.line),
  );
  return before.filter((f) => f.filePath === relPath && !still.has(f.line));
}

async function createEnvExample(agentDir: string, findings: Finding[], options?: FixOptions): Promise<string | null> {
  const envVars = new Set<string>();

  for (const finding of findings) {
    if (finding.id === 'CRED-001') {
      // Extract credential type from title
      const match = finding.title.match(/Exposed (.+)/);
      if (match) {
        const envName = match[1]
          .toUpperCase()
          .replace(/[^A-Z0-9]/g, '_')
          .replace(/_+/g, '_');
        envVars.add(envName);
      }
    }
  }

  if (envVars.size === 0) return null;

  const envExamplePath = path.join(agentDir, '.env.example');
  const lines = ['# Required environment variables', '# Copy to .env and fill in values', ''];
  for (const v of envVars) {
    lines.push(`${v}=`);
  }
  lines.push('');

  // An `.env.example` already there is copied before it is replaced; one this
  // run creates is recorded as absent, so `rollback` can remove it.
  const destination = await writeDestination(envExamplePath, agentDir, options);
  if (destination === null) return null;

  try {
    fs.writeFileSync(destination, lines.join('\n'), 'utf-8');
  } catch (err) {
    options?.onWriteFailed?.(envExamplePath, writeFailureReason(err), 'filesystem');
    return null;
  }
  return '.env.example';
}

// --- Plugin Implementation ---

export const metadata: PluginMetadata = {
  packageName: 'hackmyagent',
  displayName: 'Credential Protection',
  description: 'Scan for hardcoded secrets and replace with environment variable references',
  version: VERSION,
  findings: ['CRED-001', 'CRED-002', 'CRED-003', 'CRED-004', 'CRED-005'],
  scoreImprovement: 25,
};

export class CredVaultPlugin implements OpenA2APlugin {
  readonly metadata = metadata;
  private aimCore?: AIMCore;

  async init(options?: PluginInitOptions): Promise<void> {
    this.aimCore = options?.aimCore;
  }

  async scan(agentDir: string): Promise<Finding[]> {
    const findings: Finding[] = [];

    // Scan config files for hardcoded credentials (CRED-001)
    for (const file of CONFIG_FILES) {
      const filePath = path.join(agentDir, file);
      if (fs.existsSync(filePath)) {
        findings.push(...scanFileForCredentials(filePath, agentDir));
      }
    }

    // Scan ordinary source files for the same credential shapes (CRED-005).
    // Without this arm `fix-all` and `secure` returned opposite verdicts on one
    // tree — see the note on SOURCE_EXTENSIONS (#477).
    findings.push(...scanSourceFilesForCredentials(agentDir));

    // Scan for private key files (CRED-002)
    findings.push(...scanForKeyFiles(agentDir));

    // Scan for JWT secrets in config (CRED-004)
    findings.push(...scanForJwtSecrets(agentDir));

    // Log to aim-core audit if available
    if (this.aimCore) {
      this.aimCore.logEvent({
        plugin: 'credvault',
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

    if (!fixAllowedByPolicy(this.aimCore, 'credvault', agentDir)) return [];

    if (options?.dryRun) {
      return findings
        .filter((f) => f.autoFixable)
        .map((f) => ({
          findingId: f.id,
          description: `Would fix: ${f.title}`,
          filesModified: f.filePath ? [f.filePath] : [],
          rollbackAvailable: false,
        }));
    }

    // Fix CRED-001: Replace hardcoded credentials with env var references
    const credFindings = findings.filter((f) => f.id === 'CRED-001');
    if (credFindings.length > 0) {
      const allModified: string[] = [];
      const resolved: Finding[] = [];
      // Where each write landed (a link resolved), and the names written.
      const destinations = new Set<string>();
      const writtenNames = new Set<string>();

      for (const file of CONFIG_FILES) {
        const filePath = path.join(agentDir, file);
        if (fs.existsSync(filePath)) {
          const written = await fixCredentialsInFile(filePath, agentDir, options, destinations);
          allModified.push(...written);
          for (const rel of written) writtenNames.add(rel);
        }
      }

      // Judged once every write is made, on the files as the last write left
      // them. A finding is fixed only in a file this run wrote, and only where
      // the written file no longer holds it. A file whose write failed, or a
      // line the replacement does not reach (a `.env` value flagged by its key
      // name, a key of a kind each write to the file already used its one
      // replacement on), keeps its finding outstanding.
      //
      // Two listed names can be one file: `config.json` a link to `mcp.json`
      // in the same directory. Each write replaces one key of a kind, so the
      // file is written under the first name, and again under the second only
      // when it still holds a key. Either way every name that resolves to a
      // file this run wrote is judged here, written under that name or not,
      // and after the last write: a key removed under the second name is gone
      // from the first name too.
      const writtenReal = new Set<string>();
      for (const d of destinations) {
        try { writtenReal.add(fs.realpathSync(d)); } catch { /* gone since the write: proves nothing */ }
      }
      // One entry for each line of each file that lost its finding, whatever
      // number of names reach the file: the credentials replaced.
      const replacedLines = new Set<string>();
      for (const file of CONFIG_FILES) {
        // The name as the findings and the writes spell it.
        const rel = path.relative(agentDir, path.join(agentDir, file));
        let real: string | null = null;
        try { real = fs.realpathSync(path.join(agentDir, file)); } catch { /* not there */ }
        if (!writtenNames.has(rel) && !(real !== null && writtenReal.has(real))) continue;
        for (const f of resolvedInFile(agentDir, rel, credFindings)) {
          resolved.push(f);
          replacedLines.add(`${real ?? rel}\0${f.line}`);
        }
      }

      if (resolved.length > 0) {
        // Names only the variables of credentials that were replaced.
        const envExample = await createEnvExample(agentDir, resolved, options);
        if (envExample) allModified.push(envExample);

        remediations.push({
          findingId: 'CRED-001',
          description: `Replaced ${replacedLines.size} hardcoded credential(s) with environment variable references`,
          filesModified: allModified,
          rollbackAvailable: false,
          resolved: resolved.map((f) => ({ filePath: f.filePath!, line: f.line })),
        });
      } else if (allModified.length > 0) {
        // Written, yet every finding is still there: reported as a change, not
        // as a fix, so the files are named and nothing counts as fixed.
        remediations.push({
          findingId: 'CRED-001',
          description: 'Rewrote credential-shaped values; the reported findings are still present',
          filesModified: allModified,
          rollbackAvailable: false,
          resolved: [],
        });
      }
    }

    // Fix CRED-004: Note about JWT secrets
    const jwtFindings = findings.filter((f) => f.id === 'CRED-004');
    if (jwtFindings.length > 0) {
      for (const finding of jwtFindings) {
        if (finding.filePath) {
          const modified = await fixCredentialsInFile(
            path.join(agentDir, finding.filePath),
            agentDir,
            options,
          );
          if (modified.length > 0) {
            remediations.push({
              findingId: 'CRED-004',
              description: 'Replaced JWT secret with environment variable reference',
              filesModified: modified,
              rollbackAvailable: false,
              // Only the file this pass wrote: the same finding in a file
              // that was refused, or left as it was, stays outstanding.
              resolved: [{ filePath: finding.filePath }],
            });
          }
        }
      }
    }

    // Log remediation to aim-core
    if (this.aimCore) {
      for (const r of remediations) {
        this.aimCore.logEvent({
          plugin: 'credvault',
          action: 'fix.applied',
          target: r.findingId,
          result: 'allowed',
          metadata: { filesModified: r.filesModified },
        });
      }

      this.aimCore.setTrustHints({ secretsManaged: true });
    }

    return remediations;
  }

  async status(): Promise<PluginStatus> {
    return {
      name: metadata.displayName,
      version: metadata.version,
      active: false,
      findingsCount: 0,
    };
  }

  async uninstall(): Promise<void> {
    // No persistent state
  }
}

export function createPlugin(): CredVaultPlugin {
  return new CredVaultPlugin();
}
