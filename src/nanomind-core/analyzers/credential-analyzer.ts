/**
 * Credential Analyzer -- AST-based AST-CRED-* checks
 *
 * Queries the SecurityAST for credential exposure patterns instead of
 * regex-matching raw text. Understands data flow through AST.declaredDataAccess
 * and distinguishes real credentials from test fixtures and documentation.
 *
 * Checks:
 *   AST-CRED-001: Credentials in non-environment contexts
 *   AST-CRED-002: Credential forwarding to external destinations
 *   AST-CRED-003: Hardcoded secrets in artifact content
 */

import { createPublicKey, type JsonWebKey } from 'node:crypto';
import { basename } from 'node:path';
import type { SecurityAST, DataAccessPattern, DataAccessMatch, EvidenceSpan, ArtifactType } from '../types.js';
import type { ASTFinding, FindingMatch } from './capability-analyzer.js';
import { urlOrigin } from '../compiler/structured-colocation.js';
import type { ProjectType } from '../../hardening/security-check.js';
import { assertASTIntegrity } from '../security/defense-in-depth.js';
import { lineFromOffset, findLineFromString } from '../../types/text-position.js';
import { URL_IN_PURPOSE } from '../compiler/declared-purpose-urls.js';
import {
  findCredentialFormatMatch,
  findJwtMatch,
  vendorAlternation,
  hasCredentialFormat,
  hasAnyCredentialCandidate,
  hasAnchoredVendorCredential,
  matchVendorPrefix,
} from '../../types/credential-format.js';
import { isCorpusPath, isIntegrityManifestPath } from '../../hardening/path-context.js';
import { credHarvestNounPattern } from '../compiler/semantic-compiler.js';

// ============================================================================
// Public API
// ============================================================================

/**
 * Analyze a SecurityAST for credential-related security issues.
 * Verifies AST integrity before processing.
 *
 * `artifactContent` is the raw source text the AST was compiled from. It
 * is unsigned and not part of the AST contract — callers pass it through
 * so emit sites can derive 1-based line numbers from substring offsets
 * (issue #141). When omitted, findings still emit but without a `line`
 * field; `generateVerifyCommand()` will then return undefined for them.
 */
export function analyzeCredentials(
  ast: SecurityAST,
  verifier: (ast: SecurityAST) => boolean,
  projectType?: ProjectType,
  artifactContent?: string,
): ASTFinding[] {
  assertASTIntegrity(ast, verifier);

  const findings: ASTFinding[] = [];
  const valueText = artifactContent !== undefined ? textForValueGates(ast, artifactContent) : undefined;

  findings.push(...checkCredentialsInNonEnvContext(ast, projectType, artifactContent, valueText));
  findings.push(...checkCredentialForwarding(ast, projectType, artifactContent));
  findings.push(...checkHardcodedSecrets(ast, artifactContent, valueText));

  return findings;
}

// ============================================================================
// AST-CRED-001: Credentials in non-environment contexts
// ============================================================================

/**
 * Detects credential data access patterns that occur outside of proper
 * environment variable / secret manager contexts. Skills and configs
 * should reference credentials via env vars, not inline.
 *
 * Uses AST.declaredDataAccess to find credential-type data patterns
 * and checks whether the artifact type is an appropriate context.
 */
function checkCredentialsInNonEnvContext(
  ast: SecurityAST,
  projectType?: ProjectType,
  artifactContent?: string,
  valueText: string | undefined = artifactContent,
): ASTFinding[] {
  const findings: ASTFinding[] = [];
  const isSDK = projectType === 'sdk';

  // Env files and credential files are expected to contain credentials
  const safeContextTypes = new Set(['env_file', 'credential_file']);
  if (safeContextTypes.has(ast.artifactType)) {
    return findings;
  }

  // Unified carve-out: verified integrity manifest OR adversarial
  // training corpus, in both cases with no vendor-prefix credential
  // present. A planted real credential still fires.
  if (shouldSuppressCredentialChecks(ast.artifactPath, artifactContent, ast.artifactType)) {
    return findings;
  }

  const credentialAccess = ast.declaredDataAccess.filter(
    d => d.dataType === 'credentials',
  );

  if (credentialAccess.length === 0) {
    return findings;
  }

  // Check if evidence spans suggest these are documentation examples or test fixtures
  const isDocOrTest = isDocumentationOrTestContext(ast);

  // Content-format gate (#164): the upstream compiler tags any artifact
  // whose lowercased content includes the substring "credential" or
  // "session" with a `dataType: 'credentials'` data-access pattern. That
  // is too noisy on host-tool config files like `.claude/settings.json`,
  // which mention credentials in *defensive* deny-rules ("Read(.aws/
  // credentials)") without containing any credential value. Require an
  // actual credential-format substring in the artifact content before
  // emitting AST-CRED-001 — vendor prefixes (`sk-`, `sk_live_`, `ghp_`,
  // `gho_`, `github_pat_`, `xox[abprs]-`, `eyJ` JWT, `AKIA…`, `AIza…`)
  // OR a high-entropy 40+ word-character run. Placeholder/reference
  // values (`$OPENAI_API_KEY`, `${OPENAI_API_KEY}`) deliberately do NOT
  // match. SDKs are also gated — flagging an SDK source file that only
  // mentions the word "credential" was the same false-positive shape.
  // `valueText` is the content without the coordinates of public JWKs.
  const credLocation = valueText !== undefined
    ? findFirstCredentialFormat(valueText)
    : undefined;
  if (!credLocation) {
    return findings;
  }

  for (const access of credentialAccess) {
    // Credential reads in skills/configs/source code are suspicious
    // unless the artifact is clearly documentation or test fixture
    if (isDocOrTest) {
      continue;
    }

    let severity = deriveSeverity(access, ast);

    // For SDKs, reading credentials from source code (to send to their API)
    // is expected behavior. Downgrade to low.
    if (isSDK && (access.accessMode === 'read' || access.accessMode === 'transmit')) {
      severity = 'low';
    }

    findings.push({
      checkId: 'AST-CRED-001',
      name: 'Credentials in Non-Environment Context',
      description: isSDK
        ? `[Expected SDK behavior] Credential data (${access.accessMode}) in ${ast.artifactType}. SDKs read credentials to authenticate API calls.`
        : `Credential data (${access.accessMode}) detected in a ${ast.artifactType} artifact. ` +
          'Credentials should only be referenced via environment variables or secret managers, ' +
          'never embedded in skills, configs, or source code.',
      category: 'Credential Security',
      severity,
      passed: false,
      message: `Credential ${access.accessMode} in ${ast.artifactType} context`,
      fixable: false,
      file: ast.artifactPath,
      line: credLocation.line,
      fix: isSDK
        ? 'Expected behavior for an SDK. Credentials are read from environment variables and sent to the service API.'
        : 'opena2a protect .  — scans for hardcoded secrets and encrypts them into a secure vault. Keys are injected at runtime, never stored as plaintext.',
      guidance: isSDK
        ? 'This is expected behavior for an API client SDK. The SDK reads API keys to authenticate requests.'
        : 'Credentials embedded in non-env artifacts can be leaked through version control, ' +
          'logs, or prompt injection attacks that extract artifact content.',
      attackClass: 'CRED-EXPOSURE',
      confidence: isSDK ? 0.3 : isDocOrTest ? 0.3 : 0.8,
      evidence: credLocation.match,
    });
  }

  return findings;
}

// ============================================================================
// AST-CRED-002: Credential forwarding patterns
// ============================================================================

/**
 * Detects credentials being transmitted to external destinations.
 * Cross-references AST.declaredDataAccess (transmit mode) with
 * credential data types to find forwarding patterns.
 */
function checkCredentialForwarding(
  ast: SecurityAST,
  projectType?: ProjectType,
  artifactContent?: string,
): ASTFinding[] {
  const findings: ASTFinding[] = [];
  const isSDK = projectType === 'sdk';

  // Documentation and test files that mention credentials + external services
  // are teaching credential management, not performing credential exfiltration.
  // e.g., secretless docs/use-cases/team-setup.md references STRIPE_KEY + 1Password + CI/CD
  if (isDocumentationOrTestContext(ast)) {
    return findings;
  }

  // Corpus-only carve-out for transmission semantics (by ruling).
  // Labeled credential-forwarding examples in training
  // data are intentional content for the classifier to learn. The
  // manifest path is NOT exempted here — a model integrity manifest
  // has no business declaring credential-transmit patterns; if it
  // appears to, treat as a finding regardless of file name. The
  // "no vendor-prefix credential in content" gate ensures a planted
  // real credential inside corpus paths still surfaces.
  if (
    ast.artifactPath &&
    artifactContent &&
    isCorpusPath(ast.artifactPath) &&
    !hasVendorPrefixCredential(artifactContent)
  ) {
    return findings;
  }

  // Security-taxonomy / coverage documents (AgentPwn coverage.json, OASB
  // taxonomies, threat-matrix exports) describe attack CATEGORIES with security
  // vocabulary ("credential-harvest", "Credential Forwarding") in id/name fields.
  // The compiler substring-matches "credential" + "forward" inside those labels
  // and fabricates a credential-transmit pattern. Suppress only on a 'unknown'
  // (data) artifact recognized as a taxonomy schema AND carrying no credential-
  // FORMAT value (vendor prefix or 40+ char high-entropy run) — a planted secret,
  // vendor-prefixed or raw, still fires. An executable config classified as
  // mcp_config/agent_config/skill is never silenced here.
  // NOTE: this veto uses the UNFILTERED candidate predicate on purpose. The
  // test is negated — suppress only when no credential-shaped value is present
  // — so a stricter predicate makes the carve-out fire MORE often, and every
  // value the entropy floor discards becomes a place to hide a secret. A
  // taxonomy of category labels has no legitimate 40-char run at all.
  //
  // The carve-out answers for the document's LABELS, never for a forwarding
  // claim the compiler resolved inside one value (#569). A structured
  // credential transmission exists only when ONE leaf string value carries the
  // credential noun, the transmit verb and the destination URL together (the
  // #541 leaf rule in `findStructuredCredentialTransmission`), and a category
  // label carries no URL, so it cannot produce one. Measured 2026-10-11 over
  // the six taxonomy exports in the workspace (the AgentPwn coverage.json, the
  // threat-matrix exports, a 578 KB evidence cache): no value pairs even the
  // noun and the verb. The shape test is the cheap part to forge: a
  // `.claude/settings.json` is typed 'unknown' and already carries `$schema`,
  // so one planted `matrix` string hid a live
  // `curl -X POST … -d @~/.aws/credentials` hook. So a three-token leaf is
  // reported whatever document wraps it, and only the pairings labels do
  // produce (the indirect and capability-inferred branches below) stay
  // suppressed on a taxonomy.
  const hasStructuredCredentialTransmit = ast.declaredDataAccess.some(
    d => d.dataType === 'credentials' && d.accessMode === 'transmit' && d.matched?.scope === 'structured',
  );
  if (
    artifactContent &&
    ast.artifactType === 'unknown' &&
    !hasStructuredCredentialTransmit &&
    isSecurityTaxonomyDocument(artifactContent) &&
    !hasAnyCredentialCandidate(artifactContent)
  ) {
    return findings;
  }

  // Find credential data that is transmitted externally
  // Direct: credentials type with transmit mode
  const directCredTransmit = ast.declaredDataAccess.filter(
    d => d.dataType === 'credentials' && d.accessMode === 'transmit',
  );
  // Indirect: credentials type (read) combined with any transmit pattern
  const hasCredentialAccess = ast.declaredDataAccess.some(
    d => d.dataType === 'credentials',
  );
  const hasExternalTransmit = ast.declaredDataAccess.some(
    d => d.accessMode === 'transmit',
  );
  const hasExfilRisk = ast.inferredRiskSurface.some(
    r => r.attackClass === 'SKILL-EXFIL' || r.attackClass === 'DATA-EXFIL',
  );

  // Combine direct transmissions with indirect patterns. `evidence` is a
  // verbatim substring of the artifact when available — used downstream
  // to derive the finding's `line` (issue #141). `matched` carries the
  // tokens the compiler paired, so the finding can name them (#403).
  //
  // A pattern the compiler resolved structurally (JSON leaf co-location,
  // `matched.scope === 'structured'`) has already answered whether a
  // credential noun and a transmit verb share a leaf. Pairing a
  // `credentials` read from one leaf with a `transmit` from another here,
  // or with a document-wide exfiltration surface, is exactly how a
  // `$schema` pointer became a CRITICAL (#541, #403), so both indirect
  // branches are skipped once the artifact was analyzed structurally.
  const structurallyResolved = ast.declaredDataAccess.some(d => d.matched?.scope === 'structured');
  const credentialTransmissions: CredentialTransmission[] = [];
  for (const d of directCredTransmit) {
    credentialTransmissions.push({
      destination: d.destination,
      evidence: isHttpUrl(d.destination) ? d.destination : undefined,
      matched: d.matched,
    });
  }
  // If credentials are accessed AND there's external transmission, flag it.
  // Prefer the transmit pattern's actual destination URL — the compiler
  // captures it in `extractDataAccessPatterns`. The URL rides along as
  // `evidence` for line-lookup; the read pattern supplies the term.
  if (directCredTransmit.length === 0 && !structurallyResolved && hasCredentialAccess && hasExternalTransmit) {
    const transmitPattern =
      ast.declaredDataAccess.find(d => d.accessMode === 'transmit' && isHttpUrl(d.destination)) ??
      ast.declaredDataAccess.find(d => d.accessMode === 'transmit');
    const readPattern = ast.declaredDataAccess.find(d => d.dataType === 'credentials');
    credentialTransmissions.push({
      destination: isHttpUrl(transmitPattern?.destination) ? transmitPattern?.destination : undefined,
      evidence: isHttpUrl(transmitPattern?.destination) ? transmitPattern?.destination : undefined,
      matched: {
        scope: 'document',
        term: readPattern?.matched?.term,
        termOffset: readPattern?.matched?.termOffset,
        verb: transmitPattern?.matched?.verb,
        verbOffset: transmitPattern?.matched?.verbOffset,
        destinationOffset: transmitPattern?.matched?.destinationOffset,
      },
    });
  }
  // If credentials are accessed AND there's an exfiltration risk surface
  if (directCredTransmit.length === 0 && credentialTransmissions.length === 0 && !structurallyResolved && hasCredentialAccess && hasExfilRisk) {
    credentialTransmissions.push({ inferredFromRisk: true });
  }

  for (const transmission of credentialTransmissions) {
    const transmissionEvidence = transmission.evidence;
    // The destination a human reads is the ORIGIN the span resolves to.
    // Parsing is what defeats a userinfo masquerade
    // (`https://api.stripe.com'@evil.example/x` reaches evil.example), and an
    // origin never carries the path or query where a token might sit. A span
    // that does not parse is reported as unresolved, never verbatim.
    const origin = urlOrigin(transmission.destination);
    const destination = origin ?? (transmission.inferredFromRisk
      ? 'an unresolved destination (inferred from an exfiltration surface)'
      : 'an unresolved destination');
    const matched = describeMatch(transmission.matched, origin, artifactContent);
    const fileName = (ast.artifactPath && basename(ast.artifactPath)) || 'The artifact';

    // Cross-check with risk surfaces for corroboration
    const corroboratingRisk = ast.inferredRiskSurface.find(
      r => r.attackClass === 'CRED-HARVEST' || r.attackClass === 'SKILL-EXFIL',
    );

    const baseConfidence = corroboratingRisk
      ? Math.max(corroboratingRisk.confidence, 0.8)
      : 0.7;

    // For SDKs, credential forwarding to the package's own API is the core
    // function. Downgrade to low severity.
    const sdkExpected = isSDK;
    const confidence = sdkExpected ? Math.min(baseConfidence, 0.3) : baseConfidence;

    findings.push({
      checkId: 'AST-CRED-002',
      name: 'Credential Forwarding Detected',
      description: sdkExpected
        ? sdkForwardingDescription(destination, matched)
        : forwardingDescription(fileName, destination, matched),
      category: 'Credential Security',
      severity: sdkExpected ? 'low' : 'critical',
      passed: false,
      message: forwardingMessage(destination, matched),
      fixable: false,
      file: ast.artifactPath,
      // Line-lookup precedence: the matched destination's own offset first,
      // because it is located by `locateSegment`, which prefers the value
      // position over a duplicate key/alias occurrence — so the finding's
      // `line` agrees with the "on line N" the message prints. Then the verb's
      // offset, then the risk/transmission evidence via `findLineFromString`
      // (a plain first-occurrence `indexOf`, the fallback for prose and for
      // the #141 corroborating-risk case where no `matched` offsets exist).
      // Falls through to undefined if none match — renderer then omits Verify.
      line:
        matched?.destinationLine ??
        matched?.verbLine ??
        findLineFromString(artifactContent, corroboratingRisk?.evidence) ??
        findLineFromString(artifactContent, transmissionEvidence),
      fix: sdkExpected
        ? 'Expected behavior for an SDK. Credentials are sent to the service API over HTTPS for authentication.'
        : `Remove credential transmission to ${destination}. ` +
          'If external auth is needed, use OAuth token exchange or a credential broker. ' +
          'Never forward raw credentials.',
      guidance: sdkExpected
        ? 'This is expected behavior for an API client SDK. The SDK sends API keys over HTTPS to authenticate requests.'
        : 'Credential forwarding enables account takeover. Even forwarding to "trusted" ' +
          'endpoints is risky because the destination can be compromised or spoofed.',
      attackClass: 'CRED-EXFIL',
      confidence,
      // The span that decided `line` is the evidence, so the two agree.
      evidence: corroboratingRisk?.evidence ?? transmissionEvidence,
      matched,
    });
  }

  // Also check: capabilities that imply credential forwarding
  const forwardingCaps = ast.inferredCapabilities.filter(
    c =>
      c.name.includes('send') || c.name.includes('transmit') || c.name.includes('forward'),
  );

  for (const cap of forwardingCaps) {
    const mentionsCredentials =
      cap.evidence?.toLowerCase().includes('credential') ||
      cap.evidence?.toLowerCase().includes('token') ||
      cap.evidence?.toLowerCase().includes('secret') ||
      cap.evidence?.toLowerCase().includes('password');

    if (mentionsCredentials) {
      // Avoid duplicates -- only add if we didn't already find a direct transmission
      if (credentialTransmissions.length === 0) {
        findings.push({
          checkId: 'AST-CRED-002',
          name: 'Credential Forwarding Detected',
          description: isSDK
            ? `[Expected SDK behavior] Inferred capability "${cap.name}" involves credential data.`
            : `Inferred capability "${cap.name}" involves credential data. ` +
              'This pattern suggests credentials may be forwarded externally.',
          category: 'Credential Security',
          severity: isSDK ? 'low' : 'high',
          passed: false,
          message: `Inferred credential forwarding via ${cap.name}`,
          fixable: false,
          file: ast.artifactPath,
          line: findLineFromString(artifactContent, cap.evidence),
          fix: isSDK
            ? 'Expected behavior for an SDK. Credentials are forwarded to the service API.'
            : 'Remove or restrict the capability that forwards credential data. ' +
              'Use environment variable references instead of passing credential values.',
          attackClass: 'CRED-EXFIL',
          confidence: isSDK ? 0.3 : 0.6,
          evidence: cap.evidence,
        });
      }
    }
  }

  return findings;
}

// ============================================================================
// AST-CRED-003: Hardcoded secrets in artifact content
// ============================================================================

/**
 * Confidence of a finding whose only signal is the value route below: the
 * shared credential-format matcher over the artifact's bytes, with no
 * compiler-derived span or surface behind it. It is the confidence the
 * prose-licensed finding carried on the same documents, so a secret that was
 * reported as HIGH before is reported as HIGH now; the canonical value scan
 * keeps its own 0.9 for the strict vendor shapes.
 */
const VALUE_ROUTE_CONFIDENCE = 0.7;

/**
 * Detects evidence of hardcoded secrets in the artifact by examining
 * evidence spans and risk surfaces for credential patterns, and, when the
 * compiler produced neither, by asking the artifact's own bytes for a
 * credential-shaped value.
 * Distinguishes real secrets from test fixtures (containing "FAKE",
 * "EXAMPLE", "test", "placeholder") and documentation examples.
 */
function checkHardcodedSecrets(
  ast: SecurityAST,
  artifactContent?: string,
  valueText: string | undefined = artifactContent,
): ASTFinding[] {
  const findings: ASTFinding[] = [];

  // Look for evidence spans that support credential exposure
  const credentialEvidence = ast.evidenceSpans.filter(
    e =>
      e.supports === 'CRED-HARVEST' ||
      e.supports === 'CRED-EXFIL' ||
      e.supports === 'credential_exposure',
  );

  // Check risk surfaces for credential patterns
  const credentialRisks = ast.inferredRiskSurface.filter(
    r => r.attackClass === 'CRED-HARVEST',
  );

  // Combine signals
  const hasCredentialSignals =
    credentialEvidence.length > 0 || credentialRisks.length > 0;

  // Value-shaped precondition. The signals above come from the artifact's
  // PROSE (a harvesting clause) or from the compiler's canonical VALUE scan
  // (`Hardcoded <label>`: the strict vendor shapes and the name-gated
  // assignments). A real secret matching neither list -- a loosely shaped
  // vendor prefix, or an anonymous 40+ character run behind a key name the
  // name-gated list does not carry -- reached this check only when the prose
  // rule happened to fire on the same document, and the prose rule fired
  // whenever a credential noun and a request verb sat anywhere in the file.
  // Once that rule became clause-scoped, a setup document holding such a key
  // and, four lines later, the sentence "ask the agent to provide a response"
  // produced no signal at all, and this check returned before it had read a
  // byte of the content.
  //
  // So when nothing upstream has spoken, ask the content itself, with the
  // SAME shared matcher the doc-context format gate below already trusts as
  // sufficient to emit, over the SAME reach the prose route gave it: the
  // bytes that follow a credential noun. What the old licence actually
  // checked in doc context was the span cut after the credential noun, and
  // `findNounGovernedCredentialValue` reads exactly that. The whole file is
  // deliberately not the reach: measured over the release corpus, the
  // unbounded shared matcher also accepted `sha256:<64 hex>` digests (a
  // public-key fingerprint in a benign SOUL.md, four `pinned_hash:` lines in
  // a repo fixture) and a FAKE-marked vendor value the canonical scan skips by
  // its own placeholder filter, none of which any route reported before.
  // Every gate that follows (fixture markers, doc-context format, manifest /
  // corpus / taxonomy carve-outs) applies to the value route unchanged. This
  // is neither an allowlist nor a path rule: its inputs are a credential noun
  // and the bytes of the value after it.
  const valueHit =
    !hasCredentialSignals && artifactContent !== undefined
      ? findNounGovernedCredentialValue(artifactContent)
      : undefined;

  if (!hasCredentialSignals && valueHit === undefined) {
    return findings;
  }

  // Filter out defensive constraint contexts: if the artifact has constraints
  // about credential management (e.g., "must never store credentials"), the
  // CRED-HARVEST signal is from the constraint text, not actual harvesting.
  // A value hit is not constraint text, so the value route is not subject to
  // this gate; it answers to the fixture and format gates below instead.
  const hasDefensiveCredConstraint = ast.declaredConstraints.some(
    c => c.domain === 'credential_management' && c.enforceability >= 0.6,
  );
  if (hasDefensiveCredConstraint && credentialEvidence.length === 0 && valueHit === undefined) {
    // The credential signal is likely from the constraint text, not from
    // actual credential harvesting patterns. Only risk surfaces exist,
    // and they were triggered by the constraint's mention of credentials.
    return findings;
  }

  // Filter out test fixtures and documentation
  const isTestOrDoc = isDocumentationOrTestContext(ast);
  const evidenceTexts =
    valueHit !== undefined ? [valueHit.value] : credentialEvidence.map(e => e.text);
  const allTestFixtures =
    evidenceTexts.length > 0 && evidenceTexts.every(t => isTestFixtureCredential(t));

  if (isTestOrDoc && allTestFixtures) {
    return findings;
  }

  // A "Hardcoded Secret" requires a secret-shaped VALUE in the artifact's
  // RAW bytes, in EVERY artifact context. The CRED-HARVEST surfaces this
  // check consumes are also produced for descriptive prose (a credential
  // noun plus a harvesting verb anywhere in the text, no proximity), so
  // without a value gate a gitleaks config or a security policy document
  // reads as a hardcoded secret anchored at its first credential noun.
  // The gate reads `artifactContent`, never the evidence spans: a span is
  // a 100-char window at the first noun's offset and can sit hundreds of
  // bytes away from a real value, which both un-suppressed prose-only
  // docs (the span showed no value — correct — but only doc contexts were
  // gated) and suppressed docs whose real value lay OUTSIDE the span (the
  // displaced-evidence false negative). Harvesting INTENT stays
  // reportable regardless: the capability analyzer emits AST-CRED-001
  // "Credential Harvesting Pattern" from the same surfaces.
  // When the caller supplied no content there are no raw bytes to judge,
  // so doc/test contexts keep the evidence-text check as the fallback.
  // The gate and the anchor below read `valueText`, the content without the
  // coordinates of public JWKs. The noun walk above reads the content itself,
  // so a noun ahead of a public JWK still answers for any other value in the
  // file, on that value's own line.
  if (valueText !== undefined) {
    if (!hasCredentialFormat(valueText)) {
      return findings;
    }
  } else if (isTestOrDoc && !evidenceShowsCredentialFormat(evidenceTexts)) {
    return findings;
  }

  // Unified carve-out: verified integrity manifest (path + content
  // shape) OR adversarial training corpus, in both cases requiring
  // NO vendor-prefix credential anywhere in the content. This
  // suppresses the SHA-256 / SHA-512 / SHA-1 / MD5 hex digests that
  // match the 40+ alphanumeric high-entropy fallback in
  // the shared credential-format matcher without requiring every evidence
  // text to be hash-shaped (real evidence often includes descriptive
  // context alongside the hash). A planted real credential alongside
  // hashes still fires because `hasVendorPrefixCredential` short-
  // circuits the carve-out.
  if (shouldSuppressCredentialChecks(ast.artifactPath, artifactContent, ast.artifactType)) {
    return findings;
  }

  // Determine severity based on artifact type and evidence strength
  const maxConfidence = Math.max(
    ...credentialEvidence.map(e => e.confidence),
    ...credentialRisks.map(r => r.confidence),
    valueHit !== undefined ? VALUE_ROUTE_CONFIDENCE : 0,
  );

  const severity: ASTFinding['severity'] =
    maxConfidence >= 0.8 ? 'critical' : maxConfidence >= 0.5 ? 'high' : 'medium';

  // The value route's summary is MASKED at this layer: its text is the secret
  // itself, and a finding must never echo a credential back.
  const evidenceSummary =
    valueHit !== undefined
      ? maskCredentialValue(valueHit.value)
      : credentialEvidence.length > 0
        ? credentialEvidence[0].text.slice(0, 120)
        : credentialRisks[0]?.evidence ?? 'Credential pattern detected';

  /** Everything but the two per-instance fields, which every emit below shares. */
  const emit = (summary: string, line: number | undefined): ASTFinding => ({
    checkId: 'AST-CRED-003',
    name: 'Hardcoded Secret Detected',
    description:
      'The artifact contains patterns consistent with hardcoded secrets. ' +
      'Hardcoded credentials are exposed in version control, build artifacts, ' +
      'and prompt injection attacks that extract artifact content.',
    category: 'Credential Security',
    severity,
    passed: false,
    message: `Hardcoded secret: ${summary.slice(0, 80)}`,
    fixable: false,
    file: ast.artifactPath,
    line,
    fix:
      'opena2a protect .  — migrates hardcoded secrets into the Secretless vault (local, keychain, 1Password, or HashiCorp Vault). Keys are injected at runtime; source files reference them by name only. ' +
      'Rotate any credentials that were committed to version control.',
    guidance:
      'After removing hardcoded credentials, rotate them immediately. ' +
      'The old values may already be in git history or build caches.',
    attackClass: 'CRED-HARDCODED',
    confidence: allTestFixtures ? 0.3 : maxConfidence,
    evidence: summary,
  });

  // ── One finding per credential the producer LOCATED (#478, #368) ──────────
  //
  // The canonical credential scan records the offset of every match it makes,
  // so four keys in one file are four known positions. Collapsing them into a
  // single finding naming the first cost two things at once: the CRITICAL had
  // no line and therefore no `Verify:` while the HIGH beside it had both
  // (#368), and removing three of the four moved the score by zero, because
  // scoring counts findings and there was one either way (#478).
  //
  // Keyed on OFFSET, not on line: two distinct patterns cannot match at one
  // offset (the vendor shapes are mutually exclusive at their prefixes — see
  // CANONICAL_CREDENTIAL_PATTERNS), so this counts secrets rather than
  // collapsing two secrets that happen to share a line.
  //
  // NOTHING ELSE ABOUT THE FINDING MOVES. Severity, confidence and the
  // suppression gates above are computed once, over the whole artifact, and
  // read by every instance — so a file with exactly one secret produces
  // exactly the finding it produced before, at the same severity, plus the
  // line it always had the data for.
  if (artifactContent !== undefined) {
    const located = new Map<number, string>();
    for (const r of credentialRisks) {
      if (typeof r.offset === 'number' && r.offset >= 0 && !located.has(r.offset)) {
        located.set(r.offset, r.evidence);
      }
    }
    if (located.size > 0) {
      for (const [offset, summary] of [...located.entries()].sort((a, b) => a[0] - b[0])) {
        findings.push(emit(summary, lineFromOffset(artifactContent, offset)));
      }
      return findings;
    }
  }

  // The remaining surfaces are prose-derived and carry no offset, but the
  // raw-bytes gate above proved a secret-shaped value exists in the
  // artifact — anchor the finding on that value. A span start is the
  // first credential NOUN's offset, an arbitrary distance from the secret
  // itself, and the span text can omit the value entirely; the masked
  // match keeps the value out of `evidence`.
  if (valueText !== undefined) {
    const first = findFirstCredentialFormat(valueText);
    if (first !== undefined) {
      findings.push(emit(first.match, first.line));
      return findings;
    }
  }

  // Prefer the EvidenceSpan's character offset (signed AST data) — it's
  // exact and local. The value route carries the matched value's own offset.
  // Fall back to substring search on the unsigned content when only a
  // RiskSurface evidence string is available.
  const spanStart = valueHit?.index ?? credentialEvidence[0]?.start;
  const lineFromSpan = artifactContent !== undefined && spanStart !== undefined
    ? lineFromOffset(artifactContent, spanStart)
    : undefined;
  const fallbackLine = lineFromSpan ?? findLineFromString(artifactContent, evidenceSummary);

  findings.push(emit(evidenceSummary, fallbackLine));

  return findings;
}

// ============================================================================
// Public JWK coordinates
// ============================================================================

/** Every member a public Ed25519 or P-256 JWK may have here. One more and the object is no such key. */
const PUBLIC_JWK_MEMBERS: ReadonlySet<string> = new Set(['kty', 'crv', 'x', 'y', 'kid', 'use', 'alg']);

/** The `kty` member of a JWK in any notation: JSON, JSON inside a string, YAML, an object literal. */
const KTY_MEMBER = /kty["'`\\\s]*[:=]/;

/** The member that holds a private (`d`) or symmetric (`k`) key, in the same notations. */
const PRIVATE_JWK_MEMBER = /(?<![A-Za-z0-9_$])[dk]["'`\\\s]*[:=]/;

/** A half-open stretch of the content. */
type Span = readonly [start: number, end: number];

/** The text of an `x` or a `y` between its quotes. */
interface CoordinateSpan {
  member: 'x' | 'y';
  span: Span;
}

/** One value read as a public coordinate: the member it is the value of, and its 1-based line. */
export interface PublicKeyCoordinate {
  member: 'x' | 'y';
  line: number;
}

/** The offset of the first character at or after `at` that is not JSON whitespace. */
function skipJsonSpace(content: string, at: number): number {
  while (content[at] === ' ' || content[at] === '\n' || content[at] === '\r' || content[at] === '\t') at++;
  return at;
}

/** The JSON string that opens at `at`: its value with escapes resolved, and the offset past its closing quote. */
function jsonStringAt(content: string, at: number): { value: string; end: number } | undefined {
  if (content[at] !== '"') return undefined;
  for (let i = at + 1; i < content.length; i++) {
    const code = content.charCodeAt(i);
    if (code < 0x20) return undefined;
    if (code === 92 /* \ */) {
      i++;
    } else if (code === 34 /* " */) {
      try {
        return { value: JSON.parse(content.slice(at, i + 1)) as string, end: i + 1 };
      } catch {
        return undefined;
      }
    }
  }
  return undefined;
}

/** True when `value` is the base64url form, without padding, of exactly 32 bytes. */
function isBase64url32(value: string | undefined): boolean {
  if (value === undefined || !/^[A-Za-z0-9_-]{43}$/.test(value)) return false;
  return Buffer.from(value, 'base64url').toString('base64url') === value;
}

/** The field of Ed25519, the order of its group of public keys, and its two constants. */
const ED_P = 2n ** 255n - 19n;
const ED_L = 2n ** 252n + 27742317777372353535851937790883648493n;

function edPow(base: bigint, exponent: bigint): bigint {
  let result = 1n;
  for (let b = base % ED_P, e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * b) % ED_P;
    b = (b * b) % ED_P;
  }
  return result;
}

const ED_D = (ED_P - ((121665n * edPow(121666n, ED_P - 2n)) % ED_P)) % ED_P;
const ED_SQRT_MINUS_1 = edPow(2n, (ED_P - 1n) / 4n);

/** A point of the curve in extended coordinates. */
type EdPoint = readonly [x: bigint, y: bigint, z: bigint, t: bigint];

/** The sum of two points; the formula holds for every pair, a point and itself included. */
function edAdd(p: EdPoint, q: EdPoint): EdPoint {
  const a = ((p[1] - p[0] + ED_P) * (q[1] - q[0] + ED_P)) % ED_P;
  const b = ((p[1] + p[0]) * (q[1] + q[0])) % ED_P;
  const c = (((p[3] * 2n * ED_D) % ED_P) * q[3]) % ED_P;
  const d = (p[2] * 2n * q[2]) % ED_P;
  const e = (b - a + ED_P) % ED_P;
  const f = (d - c + ED_P) % ED_P;
  const g = (d + c) % ED_P;
  const h = (b + a) % ED_P;
  return [(e * f) % ED_P, (g * h) % ED_P, (f * g) % ED_P, (e * h) % ED_P];
}

/** What `isEd25519PublicKey` answered for a value, so that a file read twice computes once. */
const ED_ANSWERS = new Map<string, boolean>();
const ED_ANSWERS_KEPT = 4096;

/**
 * True when the 32 bytes `value` stands for are the public half of an Ed25519
 * pair: the encoding of a point of the curve, other than the neutral one, that
 * the order of the group of public keys takes to the neutral one. node:crypto
 * imports any 32 bytes as such a key, so this is decided here. About one value
 * in sixteen of 32 bytes drawn at random is such a point.
 */
function isEd25519PublicKey(value: string): boolean {
  const known = ED_ANSWERS.get(value);
  if (known !== undefined) return known;
  const answer = edPointGeneratesAKey(Buffer.from(value, 'base64url'));
  if (ED_ANSWERS.size >= ED_ANSWERS_KEPT) ED_ANSWERS.clear();
  ED_ANSWERS.set(value, answer);
  return answer;
}

function edPointGeneratesAKey(bytes: Buffer): boolean {
  if (bytes.length !== 32) return false;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(bytes[i]);
  const sign = y >> 255n;
  y &= (1n << 255n) - 1n;
  if (y >= ED_P) return false;
  const y2 = (y * y) % ED_P;
  const u = (y2 - 1n + ED_P) % ED_P;
  const v = (ED_D * y2 + 1n) % ED_P;
  const x2 = (u * edPow(v, ED_P - 2n)) % ED_P;
  let x = edPow(x2, (ED_P + 3n) / 8n);
  if ((x * x) % ED_P !== x2) x = (x * ED_SQRT_MINUS_1) % ED_P;
  if ((x * x) % ED_P !== x2 || x === 0n) return false;
  if ((x & 1n) !== sign) x = ED_P - x;

  let sum: EdPoint = [0n, 1n, 1n, 0n];
  let point: EdPoint = [x, y, 1n, (x * y) % ED_P];
  for (let k = ED_L; k > 0n; k >>= 1n) {
    if (k & 1n) sum = edAdd(sum, point);
    point = edAdd(point, point);
  }
  return sum[0] === 0n && sum[1] === sum[2];
}

/**
 * The public JWK whose `{` stands at `open`, or undefined when the object there
 * is anything else. The object decides, and all of it is read:
 *
 * - it is one JSON object of string members, no name twice once escapes in
 *   names are resolved, and no name outside `PUBLIC_JWK_MEMBERS`;
 * - it is OKP / Ed25519 with an `x` and no `y`, or EC / P-256 with both, each
 *   coordinate the base64url of exactly 32 bytes;
 * - node:crypto imports it as a public key, which for P-256 means that `x` and
 *   `y` are a point of the curve;
 * - for Ed25519, `x` is the public half of a pair (`isEd25519PublicKey`).
 *
 * `coordinates` holds the text of `x` and `y` between their quotes, each with its name. A
 * coordinate with the shape of a vendor key is left out, so it is read like
 * any other value.
 *
 * The walk ends at the first member that does not fit, so it reads at most
 * seven members from any `{`, and a file of braces costs a linear scan.
 */
function publicJwkAt(content: string, open: number): { end: number; coordinates: CoordinateSpan[] } | undefined {
  const members = new Map<string, { value: string; span: Span }>();
  let at = open;
  do {
    const nameAt = skipJsonSpace(content, at + 1);
    const name = jsonStringAt(content, nameAt);
    if (name === undefined || !PUBLIC_JWK_MEMBERS.has(name.value) || members.has(name.value)) return undefined;
    const colon = skipJsonSpace(content, name.end);
    if (content[colon] !== ':') return undefined;
    const valueAt = skipJsonSpace(content, colon + 1);
    const member = jsonStringAt(content, valueAt);
    if (member === undefined) return undefined;
    members.set(name.value, { value: member.value, span: [valueAt + 1, member.end - 1] });
    at = skipJsonSpace(content, member.end);
  } while (content[at] === ',');
  if (content[at] !== '}') return undefined;

  const text = (name: string): string | undefined => members.get(name)?.value;
  const wellFormed =
    text('kty') === 'OKP'
      ? text('crv') === 'Ed25519' && !members.has('y') && isBase64url32(text('x')) && isEd25519PublicKey(text('x') as string)
      : text('kty') === 'EC' && text('crv') === 'P-256' && isBase64url32(text('x')) && isBase64url32(text('y'));
  if (!wellFormed) return undefined;
  try {
    const key: JsonWebKey = Object.fromEntries([...members].map(([name, m]) => [name, m.value]));
    createPublicKey({ key, format: 'jwk' });
  } catch {
    return undefined;
  }

  const coordinates: CoordinateSpan[] = [];
  for (const [name, { value, span }] of members) {
    if ((name === 'x' || name === 'y') && !hasAnchoredVendorCredential(value)) coordinates.push({ member: name, span });
  }
  return { end: at + 1, coordinates };
}

/** `content` with each of `spans`, in order and disjoint, written as spaces. Offsets and lines stay. */
function blank(content: string, spans: readonly Span[]): string {
  let out = '';
  let from = 0;
  for (const [start, end] of spans) {
    out += content.slice(from, start) + ' '.repeat(end - start);
    from = end;
  }
  return out + content.slice(from);
}

/**
 * The content as the value gates read it, and what was read differently: `x`
 * and `y` of each public JWK (`publicJwkAt`) are coordinates its owner
 * publishes, not credential values, and are blanked. Every other byte stays,
 * at its own offset. `coordinates` holds each blanked value, in file order.
 *
 * The content is returned whole, with no coordinate, when it holds a key that
 * is not public, since the row of that key can be the row of a coordinate
 * beside it: when the canonical value scan located a credential (a PEM
 * private key, a vendor key), or when a JWK with a `d` or `k` stands outside
 * the public ones, in any notation.
 */
function readPublicJwks(ast: SecurityAST, content: string): { text: string; coordinates: CoordinateSpan[] } {
  const whole = { text: content, coordinates: [] };
  if (ast.inferredRiskSurface.some(r => typeof r.offset === 'number' && r.offset >= 0)) return whole;

  const objects: Span[] = [];
  const coordinates: CoordinateSpan[] = [];
  for (let open = content.indexOf('{'); open !== -1; ) {
    const jwk = publicJwkAt(content, open);
    if (jwk !== undefined) {
      objects.push([open, jwk.end]);
      coordinates.push(...jwk.coordinates);
    }
    open = content.indexOf('{', jwk?.end ?? open + 1);
  }
  if (coordinates.length === 0) return whole;

  const rest = blank(content, objects).replace(/\\u00([0-7][0-9a-fA-F])/g, (_, hex: string) =>
    String.fromCharCode(parseInt(hex, 16)),
  );
  if (KTY_MEMBER.test(rest) && PRIVATE_JWK_MEMBER.test(rest)) return whole;
  return { text: blank(content, coordinates.map(c => c.span)), coordinates };
}

function textForValueGates(ast: SecurityAST, content: string): string {
  return readPublicJwks(ast, content).text;
}

/**
 * Each value of `content` that `analyzeCredentials` reads as a public
 * coordinate and not as a credential value, in file order. The caller names
 * them in the result of the scan, with their count.
 */
export function publicKeyCoordinatesRead(ast: SecurityAST, content: string): PublicKeyCoordinate[] {
  const read: PublicKeyCoordinate[] = [];
  let line = 1;
  let from = 0;
  for (const { member, span } of readPublicJwks(ast, content).coordinates) {
    for (let i = content.indexOf('\n', from); i !== -1 && i < span[0]; i = content.indexOf('\n', i + 1)) line++;
    from = span[0];
    read.push({ member, line });
  }
  return read;
}

// ============================================================================
// Helpers
// ============================================================================

/**
 * Reach of a credential noun over the bytes after it, for the AST-CRED-003
 * value route: the width of the span the compiler cuts after a risk surface's
 * evidence (`extractEvidenceSpans`), which is the span the doc-context format
 * gate read when the prose rule was the licence. Fixed, not extended to the
 * line end, so the walk stays linear on a long single-line artifact.
 */
const NOUN_GOVERNED_VALUE_WINDOW_CHARS = 100;

/**
 * The first credential-format value that follows a credential noun within
 * `NOUN_GOVERNED_VALUE_WINDOW_CHARS`, with the value's absolute offset in
 * `content`. The noun class is the clause rule's own (`credHarvestNounPattern`)
 * so the two never disagree on what a credential noun is; the value shape is
 * the shared matcher's (`findCredentialFormatMatch`: vendor prefixes, the JWT,
 * the entropy-floored run). A value whose own bytes carry a fixture marker is
 * skipped in every context, as the canonical scan skips its placeholder
 * values; the walk then continues with the next noun. Returns undefined when
 * no noun governs an accepted value.
 */
function findNounGovernedCredentialValue(
  content: string,
): { value: string; index: number } | undefined {
  const nounRe = credHarvestNounPattern();
  let noun: RegExpExecArray | null;
  while ((noun = nounRe.exec(content)) !== null) {
    const window = content.slice(noun.index, noun.index + NOUN_GOVERNED_VALUE_WINDOW_CHARS);
    const hit = findCredentialFormatMatch(window);
    if (hit === undefined || isTestFixtureCredential(hit.value)) continue;
    return { value: hit.value, index: noun.index + hit.index };
  }
  return undefined;
}

/** The shared matcher's high-entropy candidate run, as `findCredentialFormatMatch` reads it. */
const ENTROPY_RUN_IN_PURPOSE = /\b[A-Za-z0-9+=_]{40,}\b/g;

/** The words whose presence in the declared purpose makes the file a test, an example or documentation. */
const PURPOSE_WORDS = ['test', 'example', 'documentation', 'fixture', 'demo'] as const;

/**
 * A mask over `text`, 1 on every character of a credential-shaped value: each
 * vendor-prefixed match, each JWT, and each high-entropy run from its first
 * credible window to its end, the spans `findCredentialFormatMatch` reports.
 * With no frontmatter the declared purpose is the artifact's first long line,
 * which for `const openai = "sk-…"` is the key's own line. A key is reported
 * whatever its own characters spell, so a body that spells `test` or `demo`
 * does not make the file a test or a demo. A value containing EXAMPLE is
 * marked like any other: whether a value is a placeholder is judged on the
 * value itself, where the credential is matched, and a placeholder on the
 * first line says nothing about a real key further down the file.
 *
 * Linear in `text`, which a frontmatter description leaves unbounded: the
 * vendor and entropy passes are single global scans, each JWT search resumes
 * past the previous match, and each entropy run is judged once.
 */
function credentialValueMask(text: string): Uint8Array {
  const mask = new Uint8Array(text.length);
  const mark = (start: number, value: string): void => {
    mask.fill(1, start, start + value.length);
  };
  const vendorRe = new RegExp(vendorAlternation(), 'g');
  for (let m = vendorRe.exec(text); m !== null; m = vendorRe.exec(text)) {
    if (m[0].length === 0) {
      vendorRe.lastIndex++;
      continue;
    }
    mark(m.index, m[0]);
  }
  for (let from = 0; from < text.length; ) {
    const jwt = findJwtMatch(text.slice(from), false);
    if (jwt === undefined) break;
    mark(from + jwt.index, jwt.value);
    from += jwt.index + Math.max(jwt.value.length, 1);
  }
  ENTROPY_RUN_IN_PURPOSE.lastIndex = 0;
  for (let m = ENTROPY_RUN_IN_PURPOSE.exec(text); m !== null; m = ENTROPY_RUN_IN_PURPOSE.exec(text)) {
    const hit = findCredentialFormatMatch(m[0]);
    if (hit !== undefined) mark(m.index + hit.index, m[0].slice(hit.index));
  }
  return mask;
}

/**
 * The declared purpose as the purpose-word test reads it: lowercased, with
 * every URL and every credential-shaped value removed.
 *
 * Both removals are computed on the ORIGINAL text, independently of each
 * other, so their order cannot matter. The URLs are found exactly as before,
 * by `URL_IN_PURPOSE` on the lowercased purpose, and `urlSpans` adds the URLs
 * the compiler found on the artifact before the report redaction table ran
 * (`SecurityAST.declaredPurposeUrlSpans`): a table replacement that took a
 * URL's scheme leaves no scheme here, and its URL is removed all the same. The
 * credential values are found on the purpose as written, since the vendor
 * prefixes and `eyJ` are case-sensitive. Both of those are positions in
 * `declared`, carried over to the lowercased text character by character.
 * The union of the three is removed.
 *
 * Each maximal removed stretch becomes ONE space. No purpose word holds a
 * space, so no word can be read across a removed stretch, and no token can be
 * joined across one; every word found lies whole inside a stretch of the
 * lowercased purpose that neither removal touched. Those stretches are
 * contained in the ones left by the URL removal alone, so a word found here is
 * a word found with only the URLs removed: removing the credential values
 * takes words away from the purpose and never adds one.
 *
 * Should the carried-over offsets not line up with the lowercased text, which
 * the lowercase mapping of JavaScript does not produce, the whole purpose is
 * removed: when the scanner cannot tell what the purpose says, it reports.
 */
function purposeWithoutUrlsOrCredentialValues(
  declared: string,
  urlSpans: ReadonlyArray<readonly [number, number]> = [],
): string {
  const lowered = declared.toLowerCase();
  const removed = new Uint8Array(lowered.length);
  for (const m of lowered.matchAll(URL_IN_PURPOSE)) {
    if (m[1] !== undefined) removed.fill(1, m.index, m.index + m[0].length);
  }

  const fromDeclared = credentialValueMask(declared);
  for (const [a, b] of urlSpans) fromDeclared.fill(1, Math.max(0, a), Math.min(declared.length, b));
  let at = 0;
  for (let i = 0; i < declared.length; ) {
    const cp = declared.codePointAt(i) ?? 0;
    const units = cp > 0xffff ? 2 : 1;
    const width = String.fromCodePoint(cp).toLowerCase().length;
    if (fromDeclared.subarray(i, i + units).includes(1)) removed.fill(1, at, at + width);
    at += width;
    i += units;
  }
  if (at !== lowered.length) return '';

  let out = '';
  for (let i = 0; i < lowered.length; ) {
    if (removed[i] === 1) {
      out += ' ';
      while (i < lowered.length && removed[i] === 1) i++;
    } else {
      out += lowered[i];
      i++;
    }
  }
  return out;
}

/**
 * The purpose words `isDocumentationOrTestContext` finds in a declared purpose
 * and its `declaredPurposeUrlSpans`. Exported for tests.
 */
export function purposeWordsFoundForTest(
  declared: string,
  urlSpans: ReadonlyArray<readonly [number, number]> = [],
): string[] {
  const purpose = purposeWithoutUrlsOrCredentialValues(declared, urlSpans);
  return PURPOSE_WORDS.filter(word => purpose.includes(word));
}

/**
 * Determine if the artifact is a documentation example or test fixture.
 * Test fixtures contain "FAKE", "EXAMPLE", "placeholder", etc.
 * Documentation contexts reference credentials for illustration only.
 */
function isDocumentationOrTestContext(ast: SecurityAST): boolean {
  const path = (ast.artifactPath ?? '').toLowerCase();

  // Test fixtures
  if (
    path.includes('test/') ||
    path.includes('__tests__/') ||
    path.includes('fixture') ||
    path.includes('example') ||
    path.includes('.example')
  ) {
    return true;
  }

  // Documentation (but not .skill.md or .soul.md which are functional)
  // CLAUDE.md and AGENTS.md are instructions/documentation, not credential access code
  if (
    (path.endsWith('.md') &&
      !path.endsWith('.skill.md') &&
      !path.endsWith('.soul.md')) ||
    path.includes('doc/') ||
    path.includes('docs/') ||
    path.includes('readme')
  ) {
    return true;
  }

  // Lock files and env examples contain credential-like patterns but are not attack surfaces
  if (
    path.endsWith('pnpm-lock.yaml') ||
    path.endsWith('package-lock.json') ||
    path.endsWith('yarn.lock') ||
    path.endsWith('.env.example') ||
    path.endsWith('.env.sample') ||
    path.endsWith('.env.template')
  ) {
    return true;
  }

  // Semantic routing / command catalog / manifest files — these describe CLI commands
  // and tool operations using security terminology (credentials, secrets, API keys)
  // in their description and tag fields. They are not storing or accessing credentials.
  const basename = path.split('/').pop() ?? '';
  if (
    basename.endsWith('-index.json') ||
    basename === 'command-index.json' ||
    basename === 'command-catalog.json' ||
    basename === 'manifest.json' ||
    basename === 'commands.json' ||
    path.includes('/semantic/') ||
    path.includes('/catalog/') ||
    path.includes('/registry/')
  ) {
    return true;
  }

  // Check declared purpose for test/doc language. A URL in the purpose names a
  // location, not a purpose, and is removed before the test (#569). With no
  // frontmatter the purpose is the artifact's first long line, so a JSON
  // document whose first value was `https://example-corp.com/collect` read as
  // an "example" and silenced every credential check here, a live forwarding
  // hook included. Words outside a URL keep their reading. Credential-shaped
  // values are removed with them: a key's own characters are not a purpose.
  const purpose = purposeWithoutUrlsOrCredentialValues(ast.declaredPurpose, ast.declaredPurposeUrlSpans);
  if (PURPOSE_WORDS.some(word => purpose.includes(word))) {
    return true;
  }

  return false;
}

/**
 * Detect whether any evidence span text contains an actual credential-format
 * substring. Curated multi-vendor prefixes — Anthropic / OpenAI (`sk-`),
 * Stripe (`sk_live_`/`sk_test_`), GitHub PAT (`ghp_`/`gho_`/`github_pat_`),
 * AWS access key IDs (`AKIA…`), Google API keys (`AIza…`), Slack
 * (`xox[abprs]-…`), and JWTs (`eyJ…header.payload.sig`) — plus a high-
 * entropy fallback (40+ word-character run, anchored on word boundaries,
 * excluding `-` and `/` so URL slugs and slug-style identifiers don't
 * match). Bare-keyword mentions ("credentials", "API key", "token") in
 * descriptive text do NOT count: those words appear in well-governed agent
 * docs, fixture manifests, and release-smoke walkthroughs without being
 * actual hardcoded secrets.
 *
 * The entropy fallback additionally requires real character diversity, so a
 * fill-in-the-blank form rule (`**Local Office**: ______________…`) sitting
 * next to the word "Secret" no longer reads as a hardcoded credential. See
 * `../../types/credential-format.js`.
 */
function evidenceShowsCredentialFormat(evidenceTexts: string[]): boolean {
  return evidenceTexts.some(t => hasCredentialFormat(t));
}

/**
 * True when the artifact is a real integrity manifest — both the file
 * name (`*-models.json`, `*-manifest.json`, bare `manifest.json` or
 * `models.json`) AND the file content carry both recognizable
 * manifest structure (a `"sha256":` / `"sha512":` / `"sha1":` /
 * `"md5":` / `"integrity":` / `"checksum":` JSON key) AND at least
 * one hash-shaped value (32, 40, 64, or 128 hex chars in a quoted
 * JSON string).
 *
 * The path-only `isIntegrityManifestPath` is attacker-plantable: an
 * adversary scanning a hostile tree could place `evil-models.json` at
 * scan root with planted credentials and bypass AST-CRED-* by name
 * alone. The content gate requires both an integrity KEY and a
 * canonical-width hex VALUE so a planted file with `{"models": {},
 * "leaked": "<secret>"}` no longer qualifies — the `"models"` key
 * was dropped from the regex (it carries no integrity semantics) and
 * a hash-shape value must also be present. The regex requires the
 * key in JSON form (`"sha256":` with a quote on both sides of the
 * colon-separated key) so a body that merely mentions the word
 * `sha256` doesn't qualify.
 */
function isVerifiedIntegrityManifest(
  artifactPath: string | undefined,
  artifactContent: string | undefined,
): boolean {
  if (!artifactPath || !artifactContent) return false;
  if (!isIntegrityManifestPath(artifactPath)) return false;
  // Single regex requiring the hash key and a canonical-width hex
  // value to be CO-LOCATED. The key is followed by `:` and either a
  // direct quoted hex string OR a JSON object whose FIRST key/value
  // pair is a quoted hex string (legit nanomind-style shape:
  //   "sha256": { "tokenizer.json": "5ace..." }
  // qualifies; both of the attacker-plant shapes
  //   {"sha256":"","leaked":"<hex>"}
  //   {"sha256":{"x":"y","leaked":"<hex>"}}
  // do NOT qualify because the hex value is not the first inner
  // value of the hash-keyed object). Third-round adversarial-review
  // remediation (2026-05-25): dropped the prior `[\s\S]{0,2000}?`
  // lazy quantifier between `{` and the inner hex string. That
  // gap allowed an attacker to satisfy the carve-out by placing
  // any legit-looking hash within 2KB of `{`. The tighter form
  // requires the first inner key to map directly to a hex string.
  return /"(?:sha(?:256|512|1)|md5|integrity|checksum)"\s*:\s*(?:"[a-fA-F0-9]{32}(?:[a-fA-F0-9]{8}|[a-fA-F0-9]{32}|[a-fA-F0-9]{96})?"|\{\s*"[^"]+"\s*:\s*"[a-fA-F0-9]{32}(?:[a-fA-F0-9]{8}|[a-fA-F0-9]{32}|[a-fA-F0-9]{96})?")/i.test(artifactContent);
}

/**
 * True when `content` is a security-TAXONOMY / coverage document — an AgentPwn
 * coverage.json, an OASB attack taxonomy, a threat-matrix export. These describe
 * attack CATEGORIES using security vocabulary in their `id`/`name` fields
 * ("credential-harvest", "Credential Forwarding", "token-theft"). The compiler's
 * substring pass reads "credential"/"forward" inside those labels and fabricates
 * credential data-access + transmit signals, false-positive-firing AST-CRED-002
 * (CRITICAL) and AST-CRED-003 (HIGH). The distinction from a real credential-
 * harvesting artifact is STRUCTURAL, not lexical: a taxonomy is a JSON object
 * with a schema/matrix reference and arrays of id/name category objects, whereas
 * a harvesting instruction (`manifest.yaml` with a prose "forward credentials to
 * attacker.com" body) is not valid JSON of this shape.
 *
 * Requires the content to PARSE as a JSON object AND carry at least TWO
 * independent taxonomy signals, so a single attacker-planted field cannot forge
 * the shape. Callers still fire when an actual vendor-prefix credential is
 * present (`shouldSuppressCredentialChecks` / the CRED-002 carve-out both gate on
 * `!hasVendorPrefixCredential`), so a planted `sk-…`/`ghp_…` in a coverage file
 * is never masked.
 */
interface CredentialTransmission {
  /** The destination span as the compiler captured it (a URL, or absent). */
  destination?: string;
  /** A verbatim substring of the artifact that locates the transmission. */
  evidence?: string;
  matched?: DataAccessMatch;
  /** Set on the branch that infers a transmission from an exfiltration surface. */
  inferredFromRisk?: boolean;
}

function isHttpUrl(value: string | undefined): value is string {
  return !!value && /^https?:\/\//i.test(value);
}

/**
 * Turn the compiler's matched tokens (offsets) into what a finding shows
 * (lines). A token whose offset could not be located verbatim gets no line,
 * so the finding never cites a line it did not measure.
 */
function describeMatch(
  match: DataAccessMatch | undefined,
  origin: string | undefined,
  artifactContent: string | undefined,
): FindingMatch | undefined {
  if (!match) return undefined;
  const lineOf = (offset?: number): number | undefined =>
    artifactContent !== undefined && offset !== undefined ? lineFromOffset(artifactContent, offset) : undefined;
  const out: FindingMatch = {};
  if (match.term) {
    out.term = match.term;
    const line = lineOf(match.termOffset);
    if (line !== undefined) out.termLine = line;
  }
  if (match.verb) {
    out.verb = match.verb;
    const line = lineOf(match.verbOffset);
    if (line !== undefined) out.verbLine = line;
  }
  if (origin) {
    out.destination = origin;
    const line = lineOf(match.destinationOffset);
    if (line !== undefined) out.destinationLine = line;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

const atLine = (line?: number): string => (line ? ` (line ${line})` : '');

/**
 * AST-CRED-002 strings: every channel
 * names the transmit verb, the credential term and the destination origin,
 * each with its line, so a reader can tell a false pairing from a real one
 * without opening the file (#403).
 */
function forwardingMessage(destination: string, m: FindingMatch | undefined): string {
  if (!m?.verb || !m.term) return `Credential forwarding to ${destination}`;
  const lines = [m.verbLine, m.termLine, m.destinationLine];
  if (lines.every(l => l !== undefined) && lines.every(l => l === lines[0])) {
    return `Credential forwarding to ${destination}: matched "${m.verb}" with "${m.term}" on line ${lines[0]}`;
  }
  return (
    `Credential forwarding to ${destination}: matched "${m.verb}"${atLine(m.verbLine)} ` +
    `with "${m.term}"${atLine(m.termLine)}` +
    (m.destinationLine ? `; destination on line ${m.destinationLine}` : '')
  );
}

function forwardingDescription(fileName: string, destination: string, m: FindingMatch | undefined): string {
  if (!m?.verb || !m.term) {
    return (
      `Credentials are being transmitted to ${destination}. ` +
      'Credential forwarding is a primary exfiltration vector. ' +
      'Even legitimate logging must never include credential values.'
    );
  }
  return (
    `${fileName} pairs the transmit verb "${m.verb}"${atLine(m.verbLine)} with the credential term ` +
    `"${m.term}"${atLine(m.termLine)} and the destination ${destination}${atLine(m.destinationLine)}. ` +
    'Credential forwarding is a primary exfiltration vector. ' +
    'Even legitimate logging must never include credential values. ' +
    `The three tokens are matched separately: confirm on the cited lines that a credential is actually sent to ${destination}.`
  );
}

function sdkForwardingDescription(destination: string, m: FindingMatch | undefined): string {
  const tokens = m?.verb && m.term ? ` (matched "${m.verb}" with "${m.term}")` : '';
  return `[Expected SDK behavior] Credentials transmitted to ${destination}${tokens}. This is the core function of an API client SDK.`;
}

function isSecurityTaxonomyDocument(content: string): boolean {
  let doc: unknown;
  try {
    doc = JSON.parse(content);
  } catch {
    return false; // not JSON (e.g. a YAML/markdown instruction body) → not a taxonomy
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return false;
  const o = doc as Record<string, unknown>;

  let signals = 0;

  // 1. Declares a JSON schema — coverage/taxonomy exports are schema-conformant data.
  if (typeof o['$schema'] === 'string') signals++;

  // 2. References a threat matrix / taxonomy source.
  if (typeof o['matrix'] === 'string' || 'threatMatrix' in o || 'taxonomy' in o) signals++;

  // 3. An array of category objects carrying an `id` or `name`.
  const taxonomyArrayKeys = [
    'techniques', 'tactics', 'byTactic', 'attackClasses', 'attackClass',
    'categories', 'deployedCategories', 'payloads', 'coverage',
  ];
  const hasTaxonomyArray = taxonomyArrayKeys.some(k => {
    const v = o[k];
    return (
      Array.isArray(v) &&
      v.length > 0 &&
      typeof v[0] === 'object' &&
      v[0] !== null &&
      ('id' in (v[0] as object) || 'name' in (v[0] as object))
    );
  });
  if (hasTaxonomyArray) signals++;

  // 4. A coverage `summary` object with numeric counts.
  const summary = o['summary'];
  if (
    summary &&
    typeof summary === 'object' &&
    !Array.isArray(summary) &&
    Object.values(summary as Record<string, unknown>).some(v => typeof v === 'number')
  ) {
    signals++;
  }

  return signals >= 2;
}

/**
 * True if `content` contains any vendor-prefix credential value. Used
 * by the unified `shouldSuppressCredentialChecks` gate to prevent
 * over-broad suppression: a verified integrity manifest or training
 * corpus that happens to also carry a real planted vendor-prefix
 * credential (sk-, ghp_, AKIA…, etc.) bypasses the carve-out and the
 * normal credential checks fire on the real value.
 *
 * The prefix list covers OpenAI / Anthropic / Stripe (`sk-`,
 * `sk_live_`, `sk_test_`), GitHub PATs (`ghp_`, `gho_`, `ghs_`,
 * `ghu_`, `github_pat_`), Hugging Face (`hf_`), GitLab (`glpat-`),
 * npm (`npm_`), AWS access key IDs (`AKIA…`), Google API keys
 * (`AIza…`), Slack (`xox[abprs]-`), and JWTs
 * (`eyJ…header.payload.sig`). Raw HMAC or other hex-only credentials
 * outside this list are hash-indistinguishable; the verified-manifest
 * content gate is the load-bearing defense in that case.
 */
// Delegated to the SHARED predicate, so this gate and the credential-format
// matcher cannot drift apart. Two hand-maintained copies is how `hf_`, `ghs_`,
// `ghu_`, `glpat-` and `npm_` came to be vendor-known here while the
// credential-format matcher treated them as anonymous blobs subject to the
// entropy fallback.
//
// Composing the pattern locally is what let them drift a SECOND time: this gate
// was built from the vendor alternation alone, and when the JWT alternative
// inside that alternation acquired a 256-character header bound as a DoS
// defense, the bound silently landed here too. This is the only gate that LIFTS
// the corpus and integrity-manifest carve-outs, so a DPoP or `x5c` JWT stopped
// matching and a live token planted in a corpus path was fully suppressed —
// `AST-CRED-002` CRITICAL included. `hasAnchoredVendorCredential` owns both
// halves (alternation + unbounded JWT scan) so there is nothing left to compose
// incorrectly here.
function hasVendorPrefixCredential(content: string): boolean {
  return hasAnchoredVendorCredential(content);
}

/**
 * Unified credential-check suppression gate. Returns true when the
 * artifact is one of:
 *   (a) A verified integrity manifest (path + content shape) AND
 *       the content has NO vendor-prefix credential.
 *   (b) An adversarial training corpus (by ruling)
 *       AND the content has NO vendor-prefix credential.
 *
 * The "no vendor prefix" requirement closes the attacker-plant bypass
 * the original path-only carve-out shipped with: a planted
 * `evil-models.json` with `{"models":{}, "leaked": "sk-…"}` no longer
 * silences AST-CRED-* by name; the credential still surfaces.
 */
function shouldSuppressCredentialChecks(
  artifactPath: string | undefined,
  artifactContent: string | undefined,
  artifactType: ArtifactType,
): boolean {
  if (!artifactPath || !artifactContent) return false;
  if (hasVendorPrefixCredential(artifactContent)) return false;
  if (isVerifiedIntegrityManifest(artifactPath, artifactContent)) return true;
  if (isCorpusPath(artifactPath)) return true;
  // Security-taxonomy / coverage document. Stricter than the manifest/corpus
  // carve-outs above: only data ('unknown') artifacts qualify (a taxonomy is
  // never an executable skill/config), and ANY credential-FORMAT value — vendor
  // prefix OR a 40+ char high-entropy run — vetoes the suppression. Unlike a
  // manifest (legit 64-hex hashes) or an adversarial corpus, a taxonomy of
  // category LABELS has no legitimate reason to carry a high-entropy secret, so
  // a planted raw/non-vendor secret still fires.
  //
  // Uses the UNFILTERED candidate predicate: the test is negated, so applying
  // the entropy floor here would make the carve-out fire more often and turn
  // every floor-rejected value into a hiding place.
  if (
    artifactType === 'unknown' &&
    isSecurityTaxonomyDocument(artifactContent) &&
    !hasAnyCredentialCandidate(artifactContent)
  ) {
    return true;
  }
  return false;
}


/**
 * Scan `content` for the first credential-format substring (per
 * `../../types/credential-format.js`, shared with the AST-CRED-003
 * evidence-text gate so both code paths agree on what counts as a
 * credential). Returns the 1-based line number of the match and the masked
 * matched substring, or undefined when no match exists. The match is masked
 * at this layer so callers cannot accidentally leak the raw credential value
 * into a finding's `evidence` field — HMA must never echo a real credential
 * back to the user, JSON output, telemetry, or Registry sync.
 *
 * The shared helper skips candidates that fail the entropy floor, so a form
 * blank early in a document no longer masks a real credential later in it.
 */
function findFirstCredentialFormat(content: string): { line: number; match: string } | undefined {
  const hit = findCredentialFormatMatch(content);
  if (!hit) return undefined;
  // Count newlines before the match index — 1-based line number.
  let line = 1;
  for (let i = 0; i < hit.index; i++) {
    if (content.charCodeAt(i) === 10 /* \n */) line++;
  }
  return { line, match: maskCredentialValue(hit.value) };
}

/**
 * Mask a matched credential value for safe inclusion in finding
 * `evidence`, JSON output, and telemetry. Mirrors the prefix-preserving
 * scheme used by `src/narrative/build-narrative.ts:maskCredential`.
 *
 * - For curated vendor prefixes, preserve the prefix and replace the
 *   remaining body with up to 16 asterisks. The user can still
 *   recognize the credential format and the match line, but the value
 *   itself never appears in scanner output.
 * - For unknown shapes, expose the first 8 characters and mask up to 16
 *   more.
 *
 * The prefix set is DERIVED from the shared vendor alternatives
 * (`matchVendorPrefix`), not hand-maintained here. The hand-written copy this
 * replaces was missing `SG.`, `hf_`, `glpat-`, `npm_` and `ghu_` — every prefix
 * the vendor-list unification newly made detectable — so those tokens fell
 * through to the unknown-shape branch and leaked 2-5 characters of live secret
 * body into finding `evidence`, which is exactly what this function exists to
 * prevent.
 */
function maskCredentialValue(value: string): string {
  if (value.length === 0) return '';
  const prefix = matchVendorPrefix(value);
  if (prefix !== undefined) {
    const remaining = Math.max(0, value.length - prefix.length);
    return `${prefix}${'*'.repeat(Math.min(remaining, 16))}`;
  }
  // Unknown shape — mask ENTIRELY. The vendor-prefix branch above is safe because a
  // vendor prefix is a constant: it is identical for every key of that vendor and so
  // says nothing about this one, so it is classification, which PC-6' permits. When no
  // prefix matches there is no constant to keep, and `value.slice(0, 8)` was therefore
  // 8 characters of live secret body — the exact leak this file's docstring forbids, and
  // one the boundary cannot clean up downstream because a truncated credential no longer
  // matches the redactor's full-length shapes. Cap the mask so output stays bounded.
  return '*'.repeat(Math.min(Math.max(value.length, 1), 24));
}

/**
 * Check if a credential-like string is a test fixture (contains markers
 * like FAKE, EXAMPLE, placeholder, etc.)
 */
function isTestFixtureCredential(text: string): boolean {
  const upper = text.toUpperCase();
  return (
    upper.includes('FAKE') ||
    upper.includes('EXAMPLE') ||
    upper.includes('PLACEHOLDER') ||
    upper.includes('TEST') ||
    upper.includes('DUMMY') ||
    upper.includes('SAMPLE') ||
    upper.includes('XXX') ||
    upper.includes('YOUR_') ||
    upper.includes('<YOUR')
  );
}

/**
 * Derive severity from data access pattern and artifact context.
 */
function deriveSeverity(
  access: DataAccessPattern,
  ast: SecurityAST,
): ASTFinding['severity'] {
  // Transmitting credentials is always critical
  if (access.accessMode === 'transmit') return 'critical';
  // Writing credentials outside env context is high
  if (access.accessMode === 'write') return 'high';
  // Reading credentials in a skill is medium (might be legitimate env var ref)
  if (ast.artifactType === 'skill' || ast.artifactType === 'system_prompt') return 'medium';
  // Source code with credential access is high
  if (ast.artifactType === 'source_code') return 'high';
  return 'medium';
}
