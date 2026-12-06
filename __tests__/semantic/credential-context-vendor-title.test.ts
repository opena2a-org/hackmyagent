/**
 * SEM-CRED-002 and SEM-CRED-004 name the vendor of a hardcoded value from the
 * shared credential shape registry.
 *
 * The analyzer carried its own table of vendor prefixes, and it had fallen
 * behind the registry: a Hugging Face, GitLab, npm, Stripe or SendGrid value
 * was titled by its key name, or as a bare `secret`. The title now takes the
 * registry's label for the shape the value begins with.
 *
 * Two things are held here:
 *
 *   - every vendor shape the registry puts in the shared alternation is named
 *     in the title, by a label written out by hand below. The id set is
 *     compared against the registry in both directions, so a shape added to
 *     the registry without a title expectation fails, and so does a stale one;
 *   - naming the vendor moves no finding. Each vendor value is reported with
 *     the same check id, severity, file and line as a value of no vendor shape
 *     in the same place.
 *
 * The sample values come from the hand-written fixtures, never from the
 * registry, so a shape deleted from the registry cannot delete its own case.
 */
import { describe, it, expect } from 'vitest';
import { join, resolve } from 'node:path';
import { CredentialContextAnalyzer } from '../../src/semantic/structural/credential-context';
import type { AnalysisFile, SemanticFinding } from '../../src/semantic/types';
import { CREDENTIAL_SHAPES, shapesFor } from '../../src/types/credential-format';
import { SHAPE_FIXTURES } from '../helpers/credential-shape-fixtures';
import { scanForCredentialLiterals } from '../helpers/credential-literal-scan';

const REPO_ROOT = resolve(__dirname, '..', '..');
const ANALYZER_SOURCE = 'src/semantic/structural/credential-context.ts';

const analyzer = new CredentialContextAnalyzer();

/** The label each vendor shape is titled with. Written by hand. */
const EXPECTED_LABEL: Readonly<Record<string, string>> = {
  'anthropic-key': 'Anthropic API key',
  'openai-project-key': 'OpenAI project key',
  'openai-key': 'OpenAI legacy key',
  'stripe-live': 'Stripe live key',
  'stripe-test': 'Stripe test key',
  'github-pat': 'GitHub personal access token',
  'github-oauth': 'GitHub OAuth token',
  'github-server': 'GitHub app token',
  'github-user': 'GitHub user-to-server token',
  'github-fine-grained': 'GitHub fine-grained token',
  'huggingface-token': 'Hugging Face token',
  'gitlab-pat': 'GitLab personal access token',
  'npm-token': 'npm access token',
  'aws-access-key-id': 'AWS access key ID',
  'google-api-key': 'Google API key',
  'slack-token': 'Slack token',
  'sendgrid-key': 'SendGrid API key',
};

/** A value of no vendor shape, long and mixed enough to be reported. */
const UNSHAPED = 'hunt3r-Correct-Horse-9';

/** A key that names a credential and no vendor, so only the value can. */
const NEUTRAL_KEY = 'API_KEY';

type Site = {
  readonly name: string;
  readonly id: 'SEM-CRED-002' | 'SEM-CRED-004';
  readonly severity: SemanticFinding['severity'];
  readonly suffix: string;
  file(key: string, value: string): AnalysisFile;
};

const SITES: readonly Site[] = [
  {
    name: 'a JSON config pair',
    id: 'SEM-CRED-002',
    severity: 'high',
    suffix: 'hardcoded in config',
    file: (key, value) => ({
      path: 'config.json',
      content: `{\n  "name": "svc",\n  ${JSON.stringify(key)}: ${JSON.stringify(value)}\n}\n`,
      type: 'config_file',
    }),
  },
  {
    name: 'a YAML config pair',
    id: 'SEM-CRED-002',
    severity: 'high',
    suffix: 'hardcoded in config',
    file: (key, value) => ({
      path: 'config.yaml',
      content: `name: svc\n${key}: ${value}\n`,
      type: 'config_file',
    }),
  },
  {
    name: 'a quoted YAML config pair',
    id: 'SEM-CRED-002',
    severity: 'high',
    suffix: 'hardcoded in config',
    file: (key, value) => ({
      path: 'config.yaml',
      content: `name: svc\n${key}: "${value}"\n`,
      type: 'config_file',
    }),
  },
  {
    name: 'an MCP server env block',
    id: 'SEM-CRED-004',
    severity: 'critical',
    suffix: 'hardcoded in MCP server config',
    file: (key, value) => ({
      path: '.mcp.json',
      content:
        JSON.stringify({ mcpServers: { srv: { command: 'node', args: ['srv.js'], env: { [key]: value } } } }, null, 2) +
        '\n',
      type: 'mcp_config',
    }),
  },
];

function report(site: Site, key: string, value: string): SemanticFinding[] {
  return analyzer.analyze([site.file(key, value)]).filter((f) => f.id === site.id);
}

/** What places a finding: everything but the words that name it. */
function placement(findings: readonly SemanticFinding[]): string[] {
  return findings.map((f) => [f.id, f.severity, f.file, f.line].join('|')).sort();
}

describe('SEM-CRED-002 / SEM-CRED-004 name the vendor from the shared registry', () => {
  it('holds a title expectation for every shape in the shared vendor alternation, and no other', () => {
    const registry = shapesFor('vendor-alternation').map((s) => s.id).sort();
    expect(Object.keys(EXPECTED_LABEL).sort()).toEqual(registry);
    for (const id of registry) {
      expect(SHAPE_FIXTURES[id]?.sample, `no hand-written sample for ${id}`).toBeTruthy();
    }
  });

  it('keeps no vendor table of its own in the analyzer', () => {
    // What is left in the file after the table went: the `sk-` branch of the
    // SEM-CRED-003 "API key prefix" pattern, and the URL schemes the
    // SEM-CRED-001 comments and pattern name. A vendor prefix written back
    // into the file, in code or in a comment, changes this list.
    const guards = CREDENTIAL_SHAPES.flatMap((s) => [...s.guards]);
    const { witnesses } = scanForCredentialLiterals(
      REPO_ROOT,
      join(REPO_ROOT, 'src', 'semantic', 'structural'),
      guards,
    );
    expect(witnesses[ANALYZER_SOURCE]).toEqual(['sk-|x1', 'postgres://x2', 'mongodb://x1']);
  });

  for (const site of SITES) {
    describe(`in ${site.name}`, () => {
      it('reports a value of no vendor shape once, at the severity this site has always given it', () => {
        const findings = report(site, NEUTRAL_KEY, UNSHAPED);
        expect(findings).toHaveLength(1);
        expect(findings[0].severity).toBe(site.severity);
        expect(findings[0].title).toBe(`secret ${site.suffix}`);
      });

      for (const [id, label] of Object.entries(EXPECTED_LABEL)) {
        it(`titles a ${id} value "${label}" and places it where the unshaped value is placed`, () => {
          const value = SHAPE_FIXTURES[id].sample;
          const findings = report(site, NEUTRAL_KEY, value);
          expect(findings).toHaveLength(1);
          expect(findings[0].title).toBe(`${label} ${site.suffix}`);
          expect(findings[0].severity).toBe(site.severity);
          expect(placement(findings)).toEqual(placement(report(site, NEUTRAL_KEY, UNSHAPED)));
          // The label names the vendor; no part of the value does.
          const body = value.slice(-12);
          expect(findings[0].title).not.toContain(body);
          expect(findings[0].description).not.toContain(body);
        });
      }

      it('titles a JSON Web Token by its shape', () => {
        const findings = report(site, NEUTRAL_KEY, SHAPE_FIXTURES.jwt.sample);
        expect(findings).toHaveLength(1);
        expect(findings[0].title).toBe(`JSON Web Token ${site.suffix}`);
        expect(placement(findings)).toEqual(placement(report(site, NEUTRAL_KEY, UNSHAPED)));
      });

      it('titles every Slack token type "Slack token"', () => {
        const bot = SHAPE_FIXTURES['slack-token'].sample;
        for (const kind of ['a', 'b', 'p', 'r', 's']) {
          const value = bot.slice(0, 3) + kind + bot.slice(4);
          const findings = report(site, NEUTRAL_KEY, value);
          expect(findings, `xox${kind}-`).toHaveLength(1);
          expect(findings[0].title, `xox${kind}-`).toBe(`Slack token ${site.suffix}`);
        }
      });

      it('lets the value name the vendor when the key names another', () => {
        const findings = report(site, 'GITHUB_TOKEN', SHAPE_FIXTURES['huggingface-token'].sample);
        expect(findings).toHaveLength(1);
        expect(findings[0].title).toBe(`Hugging Face token ${site.suffix}`);
        expect(placement(findings)).toEqual(placement(report(site, 'GITHUB_TOKEN', UNSHAPED)));
      });

      it('still titles a value of no vendor shape by its key name', () => {
        const byKey: ReadonlyArray<readonly [string, string]> = [
          ['OPENAI_API_KEY', 'OpenAI API key'],
          ['ANTHROPIC_API_KEY', 'Anthropic API key'],
          ['AWS_SECRET_KEY', 'AWS credential'],
          ['GITHUB_TOKEN', 'GitHub token'],
          ['GOOGLE_API_KEY', 'Google API key'],
          ['STRIPE_SECRET', 'Stripe key'],
          ['TWILIO_AUTH_TOKEN', 'Twilio credential'],
          ['SENDGRID_API_KEY', 'SendGrid key'],
          ['SLACK_TOKEN', 'Slack token'],
          ['JWT_SECRET', 'JWT/session secret'],
          ['DB_PASSWORD', 'password'],
          ['PRIVATE_KEY', 'private key'],
          ['AUTH_TOKEN', 'secret'],
        ];
        for (const [key, label] of byKey) {
          const findings = report(site, key, UNSHAPED);
          expect(findings, key).toHaveLength(1);
          expect(findings[0].title, key).toBe(`${label} ${site.suffix}`);
          expect(findings[0].severity, key).toBe(site.severity);
        }
      });
    });
  }
});
