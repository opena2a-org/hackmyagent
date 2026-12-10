/**
 * The credential shape registry's own contract.
 *
 * Every expectation is a hand-written literal in
 * `__tests__/helpers/credential-shape-fixtures.ts`. Nothing here derives an
 * expectation from the implementation, because the prior art did exactly that
 * and stayed 197-assertions green over two live leaks: its corpus was generated
 * by mapping over the detector's own list, so deleting a shape deleted its test
 * case, and its oracle called the same `matchVendorPrefix` the redactor uses,
 * so an over-claiming prefix shrank the expected body by precisely the bytes
 * that leaked.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  CREDENTIAL_SHAPES,
  CREDENTIAL_REDACTION_MARKERS,
  CREDENTIAL_KEY_NAMES,
  VENDOR_PREFIX_ALTERNATIVES,
  keyNameDelimiterPattern,
  shapeAlternation,
  shapesFor,
  type CredentialShape,
  type ShapeId,
} from '../../src/types/credential-format';
import {
  SHAPE_FIXTURES,
  EXPECTED_GUARDS,
  EXPECTED_VENDOR_ALTERNATIVES,
} from '../helpers/credential-shape-fixtures';
import {
  canonicalCredentialPatternsForTest,
  scanCanonicalCredentialFormatsForTest,
} from '../../src/nanomind-core/compiler/semantic-compiler';
import { redactCredentialShapes } from '../../src/nanomind-core/security/defense-in-depth';

const byId = new Map<string, CredentialShape>(CREDENTIAL_SHAPES.map(s => [s.id, s]));

const REPO_ROOT = resolve(__dirname, '..', '..');

describe('credential shape registry — id set', () => {
  it('every registry shape has a hand-written fixture', () => {
    const missing = CREDENTIAL_SHAPES.map(s => s.id).filter(id => !(id in SHAPE_FIXTURES));
    expect(missing).toEqual([]);
  });

  it('every fixture names a registry shape — no orphans', () => {
    const orphans = Object.keys(SHAPE_FIXTURES).filter(id => !byId.has(id));
    expect(orphans).toEqual([]);
  });

  it('ids are unique', () => {
    expect(new Set(CREDENTIAL_SHAPES.map(s => s.id)).size).toBe(CREDENTIAL_SHAPES.length);
  });
});

describe('credential shape registry — patterns, never labels', () => {
  // Enumerating by label is the weakness this replaces. `xoxb-`, `xoxp-`,
  // `xoxa-`, `xoxr-` and `xoxs-` all report as one label, so narrowing the
  // pattern to `xoxb-` is invisible to any label-set assertion — and the guard
  // this supersedes carved out `PEM private key`, the one shape that leaked a
  // full 40-byte body.
  for (const id of Object.keys(SHAPE_FIXTURES)) {
    it(`${id}: composed alternation matches the hand-written source`, () => {
      const shape = byId.get(id);
      expect(shape, `no registry shape for fixture ${id}`).toBeDefined();
      expect(shapeAlternation(shape!)).toBe(SHAPE_FIXTURES[id].alternation);
    });
  }

  it('the vendor alternation is byte-identical to the hand-written list, in order', () => {
    expect(VENDOR_PREFIX_ALTERNATIVES).toEqual(EXPECTED_VENDOR_ALTERNATIVES);
  });

  it('the vendor alternation carries exactly the vendor-alternation surface', () => {
    expect(shapesFor('vendor-alternation').map(s => s.id)).toEqual([
      'anthropic-key',
      'openai-project-key',
      'openai-key',
      'stripe-live',
      'stripe-test',
      'github-pat',
      'github-oauth',
      'github-server',
      'github-user',
      'github-fine-grained',
      'huggingface-token',
      'gitlab-pat',
      'npm-token',
      'aws-access-key-id',
      'google-api-key',
      'slack-token',
      'sendgrid-key',
    ]);
  });
});

describe('credential shape registry — each shape matches its own fixture and rejects the near miss', () => {
  for (const id of Object.keys(SHAPE_FIXTURES)) {
    const fixture = SHAPE_FIXTURES[id];
    if (fixture.alternation === '') continue; // jwt: matched by scan, asserted below
    it(`${id}: sample matches, near miss does not`, () => {
      const re = new RegExp(`^(?:${fixture.alternation})$`);
      expect(re.test(fixture.sample), `sample should match ${id}`).toBe(true);
      expect(re.test(fixture.nearMiss), `near miss should NOT match ${id}`).toBe(false);
    });
  }

  it('jwt is the only shape with no regex source', () => {
    const sourceless = CREDENTIAL_SHAPES.filter(
      s => s.kind === 'structural' && s.source === '',
    ).map(s => s.id);
    expect(sourceless).toEqual(['jwt']);
  });
});

describe('credential shape registry — marker totality', () => {
  it('every shape has a marker', () => {
    const unmarked = CREDENTIAL_SHAPES.filter(
      s => CREDENTIAL_REDACTION_MARKERS[s.id] === undefined,
    ).map(s => s.id);
    expect(unmarked).toEqual([]);
  });

  it('every marker names a shape — no orphan markers', () => {
    const orphans = (Object.keys(CREDENTIAL_REDACTION_MARKERS) as ShapeId[]).filter(
      id => !byId.has(id),
    );
    expect(orphans).toEqual([]);
  });

  it('markers match the hand-written expectations', () => {
    for (const id of Object.keys(SHAPE_FIXTURES)) {
      expect(CREDENTIAL_REDACTION_MARKERS[id as ShapeId], id).toBe(SHAPE_FIXTURES[id].marker);
    }
  });

  it('a marker is a constant name, never a preview of the value', () => {
    // The historical defect this closes printed the first 8 characters of an
    // unknown-shape value into evidence — 5 characters of live `hf_` body. A
    // marker that can carry body bytes is that defect one layer down.
    //
    // The property that separates a name from a preview is that a name is
    // drawn from a fixed uppercase vocabulary: no lowercase, no digits, no
    // separators other than `_`. Credential bodies are mixed-case alphanumeric
    // by construction, so any leaked byte fails this.
    //
    // A byte-run comparison against the sample cannot express this: the PEM
    // sample is a HEADER (`-----BEGIN RSA PRIVATE KEY-----`) and shares the
    // English word PRIVATE_KEY with its own marker, which is naming, not
    // leaking.
    for (const id of Object.keys(SHAPE_FIXTURES)) {
      expect(SHAPE_FIXTURES[id].marker, id).toMatch(/^\[REDACTED(?:_[A-Z]+)*\]$/);
    }
  });

  it('the marker vocabulary is small and shared, so a marker cannot encode a value', () => {
    // 22 shapes, far fewer markers: GitHub's five token types share one, and
    // Stripe's two share one. A per-value marker would show up here as a
    // marker count approaching the shape count.
    const markers = new Set(Object.values(CREDENTIAL_REDACTION_MARKERS));
    expect(markers.size).toBeLessThan(CREDENTIAL_SHAPES.length);
    expect(markers.size).toBe(16); // 22 shapes: GitHub 5 -> 1, OpenAI 2 -> 1, Stripe 2 -> 1
  });
});

describe('credential shape registry — guards', () => {
  it('every shape declares at least one guard literal', () => {
    expect(CREDENTIAL_SHAPES.filter(s => s.guards.length === 0).map(s => s.id)).toEqual([]);
  });

  it('guards match the hand-written expectations', () => {
    for (const id of Object.keys(EXPECTED_GUARDS)) {
      const shape = byId.get(id);
      expect(shape, id).toBeDefined();
      expect([...shape!.guards], id).toEqual([...EXPECTED_GUARDS[id]]);
    }
  });

  it('every registry shape appears in the hand-written guard map', () => {
    expect(CREDENTIAL_SHAPES.map(s => s.id).filter(id => !(id in EXPECTED_GUARDS))).toEqual([]);
  });
});

describe('credential shape registry — surfaces carry their reason', () => {
  const ALL: readonly string[] = [
    'format-scan',
    'vendor-alternation',
    'ast-canonical',
    'nanomind-redaction',
  ];

  it('a shape that does not reach every surface says why', () => {
    const silent = CREDENTIAL_SHAPES.filter(
      s => !ALL.every(surface => s.surfaces.has(surface as never)) && !s.rationale,
    ).map(s => s.id);
    expect(silent).toEqual([]);
  });

  it('the ast-canonical surface carries exactly 14 shapes', () => {
    // Pinned so the count cannot move — in either direction — without a
    // recorded decision. 22 shapes are known to this tree and 14 of them are
    // carried by the canonical scan's two pattern lists, which is what this
    // surface names. A fifteenth produces a finding from the same scan without
    // an entry in either list: the JWT, pinned in the next test.
    // 12 -> 14 is #543: `hf_` and `glpat-` joined the canonical list.
    expect(shapesFor('ast-canonical').length).toBe(14);
  });

  it('the JWT is reported by the canonical scan, as a scan beside its two lists', () => {
    // #1305. The shape has no regex source, so it cannot be a list entry; the
    // canonical scan calls the shared `findJwtMatch` for it. The registry
    // keeps it off the `ast-canonical` surface, which is list membership, and
    // its rationale says where it is reported. This pins both halves, so
    // neither the scan arm nor the record of it can go without the other.
    const jwt = byId.get('jwt')!;
    expect(jwt.surfaces.has('ast-canonical')).toBe(false);
    expect(jwt.rationale).toContain('the canonical scan reports it through that same findJwtMatch');
    expect(canonicalCredentialPatternsForTest().map(p => p.label)).not.toContain(jwt.label);

    // Built here from an encoded header and payload, never written out.
    const b64 = (o: object): string => Buffer.from(JSON.stringify(o)).toString('base64url');
    const token = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ sub: 'svc' })}.Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4Yz5Ab6Cd7`;
    expect(scanCanonicalCredentialFormatsForTest(`const value = "${token}";\n`).map(h => h.label)).toEqual([
      jwt.label,
    ]);
  });

  it('a rationale is a reason, not a restatement of the fact', () => {
    // A shape's absence from a surface is either a measured decision or an
    // undeclared gap, and the record has to say WHICH. The failure this pins
    // is a rationale that reads like a finding while carrying no measurement —
    // five shapes here once said "Absent from CANONICAL_CREDENTIAL_PATTERNS.
    // Same one-at-a-time re-add", which restates the surface set the reader
    // just looked at.
    //
    // Two rules. Every rationale cites a file:line, so it can be checked. And
    // a rationale shared by more than one shape must announce that it is an
    // UNDECLARED GAP rather than pose as a per-shape measurement.
    const byRationale = new Map<string, string[]>();
    for (const shape of CREDENTIAL_SHAPES) {
      if (!shape.rationale) continue;
      expect(shape.rationale, `${shape.id} rationale cites no file:line`).toMatch(/\.ts:\d+/);
      byRationale.set(shape.rationale, [...(byRationale.get(shape.rationale) ?? []), shape.id]);
    }
    for (const [rationale, ids] of byRationale) {
      if (ids.length === 1) continue;
      expect(rationale, `${ids.join(', ')} share a rationale that claims to be measured`).toContain(
        'UNDECLARED GAP',
      );
    }
  });

  it('every file:line a rationale cites still lands on what the rationale names', () => {
    // The rule above says a citation exists so it can be checked; this is the
    // check. Four rationales once pointed at `semantic-compiler.ts:1279-1330`
    // for CANONICAL_CREDENTIAL_PATTERNS after the list had moved to line 1758,
    // so a reader following them landed in unrelated code.
    //
    // A cited line resolves in one of two ways. It declares a symbol the
    // rationale names, and a cited range then ends on the line that closes
    // that declaration. Or it carries one of the shape's own guard literals,
    // which is how a rationale points at a single rule or comment inside a
    // list. A citation with a directory part (a test file) is prose and is
    // not resolved here.
    const CITED_FILES: Readonly<Record<string, string>> = {
      'semantic-compiler.ts': 'src/nanomind-core/compiler/semantic-compiler.ts',
      'defense-in-depth.ts': 'src/nanomind-core/security/defense-in-depth.ts',
      'credential-format.ts': 'src/types/credential-format.ts',
      'credential-context.ts': 'src/semantic/structural/credential-context.ts',
    };
    const DECLARATION = /^(?:export\s+)?(?:const|function)\s+([A-Za-z_$][\w$]*)/;
    const CLOSE = /^[\]}];?\s*$/;
    const linesOf = (file: string): string[] =>
      readFileSync(join(REPO_ROOT, CITED_FILES[file]), 'utf8').split('\n');
    // A symbol counts only when it reads as code (a capital or an underscore),
    // so prose such as "vendor" does not match a helper named `vendor`.
    const namedIn = (rationale: string, name: string | undefined): name is string =>
      name !== undefined && /[A-Z_]/.test(name) && new RegExp(`\\b${name}\\b`).test(rationale);
    const spanEnd = (lines: string[], at: number): number =>
      lines[at - 1].trimEnd().endsWith(';')
        ? at
        : lines.findIndex((line, i) => i >= at && CLOSE.test(line)) + 1;

    const stale: string[] = [];
    let resolved = 0;
    for (const shape of CREDENTIAL_SHAPES) {
      const rationale = shape.rationale;
      if (!rationale) continue;
      for (const [cite, file, a, b] of rationale.matchAll(/(?<![\w/.-])([\w-]+\.ts):(\d+)(?:-(\d+))?/g)) {
        if (!(file in CITED_FILES)) {
          stale.push(`${shape.id}: ${cite} names a file this test does not resolve; add it to CITED_FILES`);
          continue;
        }
        const lines = linesOf(file);
        const start = Number(a);
        const end = b === undefined ? start : Number(b);
        const first = lines[start - 1] ?? '';
        const declared = DECLARATION.exec(first)?.[1];
        const ok = namedIn(rationale, declared)
          ? end === start || spanEnd(lines, start) === end
          : end >= start && end <= lines.length && shape.guards.some(g => first.includes(g));
        if (ok) {
          resolved++;
          continue;
        }
        // Say where each symbol the rationale names is declared now, so the
        // failure carries its own fix.
        const now = lines
          .map((line, i) => ({ name: DECLARATION.exec(line)?.[1], at: i + 1 }))
          .filter(d => namedIn(rationale, d.name))
          .map(d => {
            const to = spanEnd(lines, d.at);
            return `${d.name} is at ${file}:${d.at}${to === d.at ? '' : `-${to}`}`;
          });
        stale.push(
          `${shape.id}: ${cite} reads "${first.trim().slice(0, 60)}"` +
            (now.length > 0 ? `; ${now.join(', ')}` : ''),
        );
      }
    }
    expect(stale).toEqual([]);
    // Non-vacuity: the citations above are what the rationales carry today.
    expect(resolved).toBeGreaterThanOrEqual(8);
  });

  it('the measured divergences are still the ones recorded', () => {
    // These three are the deliberate, measured exclusions. If one of them
    // becomes total, the reason it was excluded has been resolved or lost —
    // either way this test is the place that says so.
    //
    // `gitlab-pat` was the fourth, held out of `ast-canonical` because the only
    // discriminator tried was a quadratic lookahead. #543 resolved it: no
    // lookahead, a case-mix check in code, and a 480 KB timing bound in
    // `pinned-credential-shapes.test.ts`.
    expect(byId.get('gitlab-pat')!.surfaces.has('ast-canonical')).toBe(true);
    expect(byId.get('jwt')!.surfaces.has('nanomind-redaction')).toBe(false);
    expect(byId.get('sendgrid-key')!.surfaces.has('ast-canonical')).toBe(false);
    expect(byId.get('entropy-blob')!.surfaces.has('nanomind-redaction')).toBe(false);
  });
});

describe('credential shape registry — the hf_ floor exception', () => {
  // The registry's rule is one floor per shape. `hf_` is the stated exception:
  // the registry floor (the shared gate) is 20, the canonical scan and the
  // redactor are 34. These pin all three and the paragraph that states it, so
  // none of them can move without the rule text being revisited.
  const BODY = 'QwErTyUiOpAsDfGhJkLzXcVbNm1234567890';
  const token = (n: number): string => `hf_${BODY.slice(0, n)}`;

  it('the registry floor is 20', () => {
    const shape = byId.get('huggingface-token')!;
    expect(shape.kind).toBe('vendor');
    expect(shape.kind === 'vendor' && shape.body.kind === 'run' && shape.body.min).toBe(20);
    expect(shapeAlternation(shape)).toBe('hf_[a-zA-Z0-9]{20,}');
  });

  it('the canonical floor is 34', () => {
    const entry = canonicalCredentialPatternsForTest().find(p => p.label === 'Hugging Face token');
    expect(entry, 'no canonical Hugging Face entry').toBeDefined();
    const hits = (text: string): boolean => new RegExp(entry!.regex.source, entry!.regex.flags).test(text);
    expect(hits(`token = "${token(34)}"`)).toBe(true);
    expect(hits(`token = "${token(33)}"`)).toBe(false);
  });

  it('the redactor floor is 34', () => {
    expect(redactCredentialShapes(`token = "${token(34)}"`)).toBe('token = "[REDACTED_HUGGINGFACE_TOKEN]"');
    expect(redactCredentialShapes(`token = "${token(33)}"`)).not.toContain('[REDACTED_HUGGINGFACE_TOKEN]');
  });

  it('the rule text states the exception with those floors', () => {
    const source = readFileSync(join(REPO_ROOT, 'src/types/credential-format.ts'), 'utf8');
    const start = source.indexOf(' * ONE floor per shape');
    const end = source.indexOf('export const CREDENTIAL_SHAPES', start);
    expect(start).toBeGreaterThan(-1);
    const rule = source.slice(start, end);
    expect(rule).toContain('EXCEPTION, `hf_`');
    expect(rule).toContain('`body.min` is 20');
    expect(rule).toContain('both floor at 34 (`hf_[a-zA-Z0-9]{34,}`)');
  });
});

describe('credential key names', () => {
  it('carries the union of the four live vocabularies', () => {
    // Hand-written from the four sites, not imported from any of them:
    //   scanner/detect.ts:496, scanner/permission-vocabulary.ts:415,
    //   nanomind-core/security/defense-in-depth.ts:270,
    //   semantic/structural/credential-context.ts:29
    for (const name of [
      'api_key',
      'apikey',
      'secret',
      'token',
      'password',
      'passwd',
      'pwd',
      'authorization',
      'key',
      'client_secret',
      'session_secret',
      'db_password',
    ]) {
      expect(CREDENTIAL_KEY_NAMES, `missing ${name}`).toContain(name);
    }
  });

  it('has no duplicates', () => {
    expect(new Set(CREDENTIAL_KEY_NAMES).size).toBe(CREDENTIAL_KEY_NAMES.length);
  });

  it('the delimiter steps over no scheme word', () => {
    // Every optional atom between the two `\s*` runs makes the pair ambiguous
    // and the match quadratic: a `(?:bearer|basic|token)?` group here took
    // `detect` from 0.25s to 51s on a 200 KB config.
    const source = keyNameDelimiterPattern().source;
    expect(source).toBe('\\s*[:=]\\s*["\']?');
    expect(source.toLowerCase()).not.toContain('bearer');
  });

  it('returns a fresh RegExp each call', () => {
    expect(keyNameDelimiterPattern()).not.toBe(keyNameDelimiterPattern());
  });

  it('matches the separators the live sites match', () => {
    for (const sep of [': ', '=', ' = ', ':"', '= "']) {
      expect(new RegExp(`^${keyNameDelimiterPattern().source}$`).test(sep), sep).toBe(true);
    }
  });
});
