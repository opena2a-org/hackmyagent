/**
 * Skill checker module
 */

export { parseSkillIdentifier } from './skill-identifier';
export type { SkillIdentifier } from './skill-identifier';

export { analyzePermissions } from './permission-analyzer';
export type { PermissionAnalysis } from './permission-analyzer';

export { verifyPublisher, lookupDnsTxt } from './publisher-verifier';
export type {
  PublisherVerification,
  VerificationMethod,
  VerifyOptions,
} from './publisher-verifier';

export { checkSkill, SIGNATURE_NOT_CHECKED, signatureNotCheckedLine } from './check-skill';
export type {
  CheckResult,
  SignatureInfo,
  CheckOptions,
  PublisherInfo,
  PermissionInfo,
  RevocationInfo,
  RiskLevel,
} from './check-skill';

export {
  analyzeSkillDependencies,
  buildDependencyGraph,
  detectCircularDeps,
  detectPhantomDeps,
  detectUnpinnedDeps,
  parseSkillFrontmatter,
} from './skill-dependency-graph';

export type {
  SkillMetadata,
  DependencyGraph,
} from './skill-dependency-graph';
