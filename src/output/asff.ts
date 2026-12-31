/**
 * AWS Security Finding Format (ASFF) adapter.
 *
 * Transforms HMA security findings into ASFF JSON for import
 * into AWS Security Hub via BatchImportFindings API.
 *
 * Usage:
 *   hackmyagent secure --format asff
 *   hackmyagent secure --format asff | aws securityhub batch-import-findings --findings file:///dev/stdin
 *
 * Reference: https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings-format.html
 */

import { VERSION } from '../index.js';
import { countsAgainstScore } from '../ui/verdict-band';
import { assertRedactionProvenance } from '../hardening/finding-emit';
import { getTechniqueIds } from '../hardening/technique-map';

export interface SecurityFinding {
  checkId: string;
  name: string;
  severity: string;
  passed: boolean;
  fixed?: boolean;
  message?: string;
  file?: string;
  line?: number;
  // #594 — the real finding carries its remedy under these fields, never a
  // `recommendation` (which this interface declared and nothing ever set, so
  // every ASFF export was remediation-free). `fix` is the runnable/concise
  // action the text channel prints; `manualFix` is the post-auto-fix remedy;
  // `guidance` is the educational fallback.
  fix?: string;
  manualFix?: string;
  guidance?: string;
  category?: string;
  /** The other checks whose findings of the same issue this one took in. */
  alsoReportedBy?: ReadonlyArray<{ checkId: string; count: number }>;
}

interface ASSFinding {
  SchemaVersion: string;
  Id: string;
  ProductArn: string;
  GeneratorId: string;
  AwsAccountId: string;
  Types: string[];
  CreatedAt: string;
  UpdatedAt: string;
  Severity: { Label: string; Original: string };
  Title: string;
  Description: string;
  Remediation?: {
    Recommendation: {
      Text: string;
      Url: string;
    };
  };
  Resources: Array<{
    Type: string;
    Id: string;
    Details?: Record<string, unknown>;
  }>;
  ProductFields: Record<string, string>;
  RecordState: string;
  Workflow: { Status: string };
}

const SEVERITY_MAP: Record<string, string> = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
  informational: 'INFORMATIONAL',
  info: 'INFORMATIONAL',
};

const CATEGORY_TYPE_MAP: Record<string, string> = {
  credentials: 'Software and Configuration Checks/Vulnerabilities/CVE',
  mcp: 'Software and Configuration Checks/Industry and Regulatory Standards',
  network: 'Software and Configuration Checks/Vulnerabilities/CVE',
  injection: 'Software and Configuration Checks/Vulnerabilities/CVE',
  supply_chain: 'Software and Configuration Checks/Vulnerabilities/CVE',
  governance: 'Software and Configuration Checks/Industry and Regulatory Standards',
  config: 'Software and Configuration Checks/AWS Security Best Practices',
};

/**
 * Convert HMA findings to AWS Security Finding Format.
 */
export function toASSF(
  findings: SecurityFinding[],
  options: {
    awsAccountId?: string;
    awsRegion?: string;
    targetDir?: string;
  } = {},
): string {
  assertRedactionProvenance(findings, 'asff');
  const accountId = options.awsAccountId || process.env.AWS_ACCOUNT_ID || '000000000000';
  const region = options.awsRegion || process.env.AWS_REGION || 'us-east-1';
  const targetDir = options.targetDir || process.cwd();
  const now = new Date().toISOString();

  const productArn = `arn:aws:securityhub:${region}:${accountId}:product/${accountId}/default`;

  // Only include failed (not passed, not fixed) findings
  const failed = findings.filter(f => countsAgainstScore(f));

  const assfFindings: ASSFinding[] = failed.map(f => {
    const severity = SEVERITY_MAP[f.severity] || 'INFORMATIONAL';
    const category = f.category || f.checkId.split('-')[0].toLowerCase();
    const types = CATEGORY_TYPE_MAP[category]
      ? [CATEGORY_TYPE_MAP[category]]
      : ['Software and Configuration Checks'];

    const title = f.name || f.checkId;
    const techniqueIds = getTechniqueIds(f.checkId);
    const description = (f.message || f.name || f.checkId).slice(0, 1024);

    const finding: ASSFinding = {
      SchemaVersion: '2018-10-08',
      Id: `opena2a/hma/${f.checkId}/${Date.now()}`,
      ProductArn: productArn,
      GeneratorId: `hackmyagent/${f.checkId}`,
      AwsAccountId: accountId,
      Types: types,
      CreatedAt: now,
      UpdatedAt: now,
      Severity: {
        Label: severity,
        Original: f.severity,
      },
      Title: title.slice(0, 256),
      Description: description,
      Resources: [{
        Type: 'Other',
        Id: f.file || targetDir,
      }],
      ProductFields: {
        'opena2a/checkId': f.checkId,
        'opena2a/scanner': 'hackmyagent',
        'opena2a/scannerVersion': VERSION,
        // The matrix technique ids of the check, joined by commas, the
        // primary id first. A ProductFields value is a non-empty string, so
        // the key is left out for a check the vendored mapping gives none.
        ...(techniqueIds.length > 0 ? { 'opena2a/techniqueIds': techniqueIds.join(',') } : {}),
        // The other checks whose findings of the same issue this one took
        // in, as `ID:count` joined by commas. Left out when there is none.
        ...(f.alsoReportedBy?.length
          ? { 'opena2a/alsoReportedBy': f.alsoReportedBy.map((r) => `${r.checkId}:${r.count}`).join(',') }
          : {}),
      },
      RecordState: 'ACTIVE',
      Workflow: { Status: 'NEW' },
    };

    // The remedy the text channel would print, in the same precedence: the
    // runnable fix first, then the post-auto-fix remedy, then the educational
    // guidance. ASFF caps Recommendation.Text at 512 bytes (already applied).
    const remediation = f.fix ?? f.manualFix ?? f.guidance;
    if (remediation) {
      finding.Remediation = {
        Recommendation: {
          Text: remediation.slice(0, 512),
          Url: `https://hackmyagent.com/docs/checks/${f.checkId.toLowerCase()}`,
        },
      };
    }

    if (f.file) {
      finding.Resources[0].Details = {
        Other: {
          filePath: f.file,
          ...(f.line ? { lineNumber: String(f.line) } : {}),
        },
      };
    }

    return finding;
  });

  return JSON.stringify(assfFindings, null, 2);
}

/**
 * Split ASFF findings into batches of 100 (AWS API limit).
 */
export function batchASSF(assfJson: string): string[] {
  const findings = JSON.parse(assfJson);
  const batches: string[] = [];

  for (let i = 0; i < findings.length; i += 100) {
    batches.push(JSON.stringify(findings.slice(i, i + 100), null, 2));
  }

  return batches;
}
