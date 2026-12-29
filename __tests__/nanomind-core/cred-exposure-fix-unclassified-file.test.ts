/**
 * #1316 — the CRED-EXPOSURE fix sentence printed the classifier's "no type"
 * value as if it were a noun. On a file the compiler does not classify (a JSON
 * Schema, in the report) the Fix block of `Credentials in Non-Environment
 * Context` read:
 *
 *     Credentials in this unknown are exposed in version control.
 *
 * The sentence now calls an unclassified artifact a file. A classified
 * artifact keeps its type in the sentence, as before. The finding itself
 * (check, severity, file, line) is carried through unchanged: only the
 * wording of the fix differs.
 *
 * Driven through the real compiler and `enrichFindings`, so the test holds
 * the sentence a scan prints and not a copy of it.
 */
import { describe, it, expect } from 'vitest';
import { SemanticCompiler } from '../../src/nanomind-core/compiler/semantic-compiler';
import { enrichFindings } from '../../src/nanomind-core/fix-generator';
import type { ASTFinding } from '../../src/nanomind-core/analyzers/capability-analyzer';

/** The shape of the reported file: a JSON Schema whose example holds a JWK. */
const SCHEMA = JSON.stringify(
  {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: 'https://example.invalid/schemas/discovery-v1.schema.json',
    title: 'Discovery document',
    type: 'object',
    examples: [
      {
        keys: [
          {
            kty: 'OKP',
            crv: 'Ed25519',
            x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
            kid: 'example-2026',
            use: 'sig',
            alg: 'EdDSA',
          },
        ],
      },
    ],
  },
  null,
  2,
);

const SOURCE = [
  '// Service configuration',
  'const SERVICE_URL = "https://api.example.invalid";',
  'module.exports = { SERVICE_URL };',
  '',
].join('\n');

function draft(file: string, line: number): ASTFinding {
  return {
    checkId: 'AST-CRED-001',
    name: 'Credentials in Non-Environment Context',
    description: 'probe',
    category: 'credential-exposure',
    severity: 'medium',
    passed: false,
    message: 'probe',
    fixable: true,
    attackClass: 'CRED-EXPOSURE',
    file,
    line,
  };
}

describe('#1316 the CRED-EXPOSURE fix sentence names what holds the credentials', () => {
  it('calls an unclassified artifact a file, never "this unknown"', async () => {
    const ast = (await new SemanticCompiler().compile(SCHEMA, 'discovery-v1.schema.json')).ast;
    // The precondition the defect needed: the compiler gives this file no type.
    expect(ast.artifactType).toBe('unknown');

    const finding = draft('discovery-v1.schema.json', 12);
    const [enriched] = enrichFindings([finding], ast);
    const fix = enriched.fix ?? '';

    expect(fix).toContain('Credentials in this file are exposed in version control.');
    expect(fix).not.toContain('this unknown');
    expect(fix).not.toMatch(/\bunknown\b/);
    // No fragment of the file's content: not its first member line, not the key.
    expect(fix).not.toContain('$schema');
    expect(fix).not.toContain('json-schema.org');
    expect(fix).not.toContain('11qYAYKxCrfVS');
    for (const line of enriched.fixLines ?? []) expect(line).not.toMatch(/\bunknown\b/);

    // Only the wording moved: the finding is the one that went in.
    expect(enriched.checkId).toBe(finding.checkId);
    expect(enriched.severity).toBe(finding.severity);
    expect(enriched.passed).toBe(false);
    expect(enriched.file).toBe(finding.file);
    expect(enriched.line).toBe(finding.line);
  });

  it('keeps the type in the sentence for a classified artifact', async () => {
    const ast = (await new SemanticCompiler().compile(SOURCE, 'src/config.js')).ast;
    expect(ast.artifactType).toBe('source_code');

    const [enriched] = enrichFindings([draft('src/config.js', 2)], ast);

    expect(enriched.fix ?? '').toContain(
      'Credentials in this source_code are exposed in version control.',
    );
  });
});
