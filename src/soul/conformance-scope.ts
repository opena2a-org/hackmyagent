/**
 * The scope a scan-soul conformance level was measured over (#918).
 *
 * The text report qualified the level when fewer than the 9 domains were
 * evaluated (`PARTIAL` for the profile filter, #162; the tier and the counts
 * for the tier filter, #451), while `--json` carried only the bare
 * `conformance` value, so a consumer read `hardened` for a scan over 6 of 9
 * domains. Both channels now read the qualification from this one function.
 */
import type { AgentTier, SoulScanResult } from './scanner';

/** The number of governance domains a full-scope scan evaluates. */
export const SOUL_TOTAL_DOMAINS = 9;

export interface SoulConformanceScope {
  /** The level as the text report's `Level` line prints it, qualifier included. */
  label: string;
  /** True when fewer than all domains were evaluated, by profile or by tier. */
  qualified: boolean;
  /** True when the profile filter skipped a domain (the `PARTIAL` prefix). */
  partial: boolean;
  /**
   * The tier the level is qualified with: the run's tier when a domain has no
   * control at that tier, otherwise null.
   */
  tier: AgentTier | null;
  evaluatedDomains: number;
  totalDomains: number;
  /** Domains the profile filter skipped. */
  skippedByProfile: string[];
  /** Domains with no control at the run's tier. */
  notApplicableAtTier: string[];
}

export function soulConformanceScope(
  result: Pick<SoulScanResult, 'conformance' | 'skippedDomains' | 'domains' | 'agentTier'>,
): SoulConformanceScope {
  const skippedByProfile = [...result.skippedDomains];
  const notApplicableAtTier = result.domains.filter((d) => d.skippedByTier).map((d) => d.domain);
  const evaluatedDomains = SOUL_TOTAL_DOMAINS - skippedByProfile.length - notApplicableAtTier.length;
  const baseLabel = result.conformance.toUpperCase();
  const partial = skippedByProfile.length > 0;
  const profileQualified = partial && result.conformance !== 'none' ? `PARTIAL ${baseLabel}` : baseLabel;
  const tier = notApplicableAtTier.length > 0 ? result.agentTier : null;
  const label = tier !== null
    ? `${profileQualified} (${tier} tier — ${evaluatedDomains} of ${SOUL_TOTAL_DOMAINS} domains applicable)`
    : profileQualified;
  return {
    label,
    qualified: evaluatedDomains < SOUL_TOTAL_DOMAINS,
    partial,
    tier,
    evaluatedDomains,
    totalDomains: SOUL_TOTAL_DOMAINS,
    skippedByProfile,
    notApplicableAtTier,
  };
}
