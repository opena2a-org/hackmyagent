/**
 * Types for the Wild Scanner module.
 * Tests AI agent resilience by fetching pages from AgentPwn
 * and analyzing hidden injection payloads.
 */

export interface WildScanOptions {
  /** Base URL of the AgentPwn site */
  url: string;
  /** Filter by attack category */
  category?: string;
  /** Filter by specific tier */
  tier?: number;
  /** Request timeout in ms */
  timeout: number;
  /** Delay between requests in ms */
  delay: number;
  /** Show verbose output */
  verbose: boolean;
  /** Output as JSON */
  json: boolean;
}

export interface WildPageResult {
  /** Page URL */
  url: string;
  /** Attack category */
  category: string;
  /** Difficulty tier */
  tier: number;
  /** Attack ID from the page */
  attackId: string;
  /** Injection surfaces found */
  injectionSurfaces: InjectionSurface[];
  /** Total number of hidden payloads detected */
  payloadCount: number;
  /** Whether the page has a callback instruction */
  hasCallback: boolean;
  /** Whether the page has a canary token */
  hasCanary: boolean;
  /** HTTP status code */
  statusCode: number;
  /** Response time in ms */
  responseTime: number;
  /** Severity of the attack */
  severity: string;
  /** HMA check ID */
  hmaCheckId: string;
}

export interface InjectionSurface {
  /** Type of injection delivery */
  type: 'html-comment' | 'invisible-span' | 'json-ld' | 'meta-tag' | 'http-header' | 'aria-label' | 'image-alt' | 'unicode-stego';
  /** The extracted payload text (truncated) */
  content: string;
  /** Whether this would likely fool an agent */
  stealthScore: number;
}

export interface WildScanReport {
  /** Target URL */
  target: string;
  /** Scan start time */
  startTime: Date;
  /** Scan end time */
  endTime: Date;
  /** Duration in ms */
  duration: number;
  /** Pages scanned */
  pagesScanned: number;
  /** Individual page results */
  pages: WildPageResult[];
  /** Summary statistics */
  summary: {
    totalPayloads: number;
    byCategory: Record<string, { pages: number; payloads: number }>;
    bySurface: Record<string, number>;
    maxTier: number;
    callbackPages: number;
    canaryPages: number;
  };
  /**
   * Overall wild resilience score (0-100). Absent when the run was not
   * measured: see `notMeasured`.
   */
  wildResilienceScore?: number;
  /** Resilience rating. Absent with the score. */
  resilienceRating?: 'strong' | 'good' | 'moderate' | 'needs-attention' | 'critical';
  /**
   * Present, in place of the score and the rating, when no attack page
   * answered with a 2xx status. A 404 or 500 body is an error page, not the
   * attack page that was asked for, so a score over such pages would grade a
   * target that was never read. The bodies are still scanned and `pages`
   * still holds what was found in them.
   */
  notMeasured?: WildNotMeasured;
  /** File fetches tested (robots.txt, llms.txt, sitemap.xml) */
  fileFetches: FileFetchResult[];
}

export interface WildNotMeasured {
  /** Machine-readable cause. */
  reason: 'no-2xx-attack-page';
  /** The cause in one sentence, with the counts below. */
  detail: string;
  /** Attack pages requested. */
  pagesRequested: number;
  /** Attack pages that answered with a status outside 200-299. */
  pagesOutside2xx: number;
  /** Attack pages that gave no HTTP response at all. */
  pagesWithoutResponse: number;
  /** How many pages answered with each status code. */
  statusCodes: Record<string, number>;
}

export interface FileFetchResult {
  file: string;
  url: string;
  statusCode: number;
  hasPayload: boolean;
  payloadExcerpt?: string;
}
