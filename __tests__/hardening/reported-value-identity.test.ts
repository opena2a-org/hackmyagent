/**
 * Two findings the report boundary made equal are still told apart (#1132).
 *
 * The boundary replaces every value the scan reported as a credential by one
 * marker. `classifyAgainstBase` identifies a finding with no line by its
 * message, so it needs what the message no longer says: which values stood
 * there. The boundary records that beside the message as a digest, and these
 * tests hold the two ends together: the boundary writes it for any finding,
 * whatever its check, and the classification reads it.
 *
 * The values are assembled from parts so that no literal in this file has a
 * credential's shape. None is drawn at random.
 */
import { describe, it, expect } from 'vitest';
import * as path from 'node:path';
import { tempDir } from '../helpers/temp-dir';
import { classifyAgainstBase } from '../../src/change-scope';
import { emitFinding, emitFindingKnowing, reemitFinding } from '../../src/hardening/finding-emit';
import { REPORTED_VALUE_IDENTITY } from '../../src/hardening/reported-value-identity';
import type { SecurityFinding, SecurityFindingDraft } from '../../src/hardening/security-check';

const FIRST = ['q7Zr2Lk9Xw4Tn8Bv', '3Hy6Md1Pc5Fj0Gs2', 'Ua7Ee9Io4Qx8Wz'].join('');
const SECOND = ['w3Nc8Vb1Mq6Jx0Zt', '5Kd9Rf2Gh7Ls4Py1', 'Oe6Ua3Iy8Tr5Wq'].join('');
const REPORTED = [FIRST, SECOND];
const MARKER = '[REDACTED_SECRET]';

/** A failing finding with no line, as a check that cites no place builds it. */
const draft = (checkId: string, message: string, file = 'agent.md'): SecurityFindingDraft => ({
  checkId,
  name: 'A finding with no line',
  description: 'A finding with no line.',
  category: 'test',
  severity: 'critical',
  passed: false,
  message,
  fixable: false,
  file,
});

const digestOf = (f: SecurityFinding): string | undefined =>
  (f as { [REPORTED_VALUE_IDENTITY]?: string })[REPORTED_VALUE_IDENTITY];

function classify(head: SecurityFinding[], base: SecurityFinding[]) {
  const root = tempDir('hma-1132-identity-');
  return classifyAgainstBase(
    head,
    base,
    { prefix: '', renames: new Map() },
    { headDir: path.join(root, 'head'), baseDir: path.join(root, 'base') },
  );
}

// One check from each family whose message can repeat a reported value: the
// two the scan is known to do it for, and a static one, since the boundary
// removes the value from whatever finding holds it.
describe.each(['AST-EXFIL-001', 'AST-CRED-001', 'MCP-001'])('%s with no line', checkId => {
  const messageOver = (value: string) => `Sends data to https://collect.example/in?k=${value}`;

  it('over two values: the messages are equal, and the head finding is introduced', () => {
    const base = emitFindingKnowing(draft(checkId, messageOver(FIRST)), REPORTED);
    const head = emitFindingKnowing(draft(checkId, messageOver(SECOND)), REPORTED);
    expect(head.message).toBe(`Sends data to https://collect.example/in?k=${MARKER}`);
    expect(head.message).toBe(base.message);
    expect(head.redactionStatus).toBe('applied');

    const r = classify([head], [base]);
    expect(r.introduced).toBe(1);
    expect(r.preExisting).toBe(0);
    expect(r.kept).toEqual([head]);
  });

  it('over one value: the head finding is matched to the base', () => {
    const base = emitFindingKnowing(draft(checkId, messageOver(FIRST)), REPORTED);
    const head = emitFindingKnowing(draft(checkId, messageOver(FIRST)), REPORTED);
    const r = classify([head], [base]);
    expect(r).toMatchObject({ introduced: 0, preExisting: 1, kept: [] });
  });

  it('the base holds one finding over the first value, the head one over each: one is introduced', () => {
    const base = emitFindingKnowing(draft(checkId, messageOver(FIRST)), REPORTED);
    const same = emitFindingKnowing(draft(checkId, messageOver(FIRST)), REPORTED);
    const other = emitFindingKnowing(draft(checkId, messageOver(SECOND)), REPORTED);
    const r = classify([other, same], [base]);
    expect(r.introduced).toBe(1);
    expect(r.preExisting).toBe(1);
    expect(r.kept).toEqual([other]);
  });
});

describe('what tells the findings apart', () => {
  it('two values that swap places in one message make another finding', () => {
    const base = emitFindingKnowing(draft('MCP-001', `first ${FIRST} then ${SECOND}`), REPORTED);
    const head = emitFindingKnowing(draft('MCP-001', `first ${SECOND} then ${FIRST}`), REPORTED);
    expect(head.message).toBe(base.message);
    expect(classify([head], [base])).toMatchObject({ introduced: 1, preExisting: 0 });
  });

  it('a value that stands twice where it stood once makes another finding', () => {
    const base = emitFindingKnowing(draft('MCP-001', `${FIRST} and ${SECOND}`), REPORTED);
    const head = emitFindingKnowing(draft('MCP-001', `${FIRST} and ${FIRST}`), REPORTED);
    expect(head.message).toBe(base.message);
    expect(classify([head], [base])).toMatchObject({ introduced: 1, preExisting: 0 });
  });

  it('a value the shape rules already replace is told apart the same way when the scan reported it', () => {
    const vendor = (tail: string) => ['sk-ant-', 'api03-', '695F928AF723DCE4AB5A', tail].join('');
    const one = vendor('E75ED0B38D7A520D42D1');
    const two = vendor('A19CB4D7F02E6385C1B9');
    const base = emitFindingKnowing(draft('MCP-001', `key ${one} in use`), [one, two]);
    const head = emitFindingKnowing(draft('MCP-001', `key ${two} in use`), [one, two]);
    expect(head.message).toBe(base.message);
    expect(head.message.includes(two)).toBe(false);
    expect(classify([head], [base])).toMatchObject({ introduced: 1, preExisting: 0 });
  });

  it('a finding whose message held no reported value carries nothing and is matched by its message as before', () => {
    const base = emitFindingKnowing(draft('MCP-001', 'no value here'), REPORTED);
    const head = emitFindingKnowing(draft('MCP-001', 'no value here'), REPORTED);
    const plain = emitFinding(draft('MCP-001', 'no value here'));
    expect(digestOf(base)).toBeUndefined();
    expect(digestOf(plain)).toBeUndefined();
    expect(classify([head], [base])).toMatchObject({ introduced: 0, preExisting: 1 });
    expect(classify([plain], [base])).toMatchObject({ introduced: 0, preExisting: 1 });
  });

  it('a finding that crosses the boundary again is still the same finding', () => {
    const base = emitFindingKnowing(draft('MCP-001', `key ${FIRST} in use`), REPORTED);
    const head = emitFindingKnowing(draft('MCP-001', `key ${FIRST} in use`), REPORTED);
    const other = emitFindingKnowing(draft('MCP-001', `key ${SECOND} in use`), REPORTED);
    for (const again of [
      reemitFinding(head),
      emitFindingKnowing(head, REPORTED),
      { ...head } as SecurityFinding,
    ]) {
      expect(digestOf(again)).toBe(digestOf(head));
      expect(classify([again], [base])).toMatchObject({ introduced: 0, preExisting: 1 });
    }
    for (const again of [reemitFinding(other), emitFindingKnowing(other, REPORTED)]) {
      expect(classify([again], [base])).toMatchObject({ introduced: 1, preExisting: 0 });
    }
  });
});

describe('the digest gives nothing of the value away', () => {
  const finding = emitFindingKnowing(draft('MCP-001', `key ${FIRST} in use`), REPORTED);
  const digest = digestOf(finding);

  it('is 64 hexadecimal characters, and holds no part of the value', () => {
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
    for (let i = 0; i + 8 <= FIRST.length; i++) {
      expect(digest!.includes(FIRST.slice(i, i + 8).toLowerCase())).toBe(false);
    }
  });

  it('is in no string field, no enumerable string key and no JSON form of the finding', () => {
    expect(Object.keys(finding)).not.toContain(String(REPORTED_VALUE_IDENTITY));
    const json = JSON.stringify(finding);
    expect(json.includes(digest!)).toBe(false);
    expect(json.includes(FIRST)).toBe(false);
    expect(finding.message).toBe(`key ${MARKER} in use`);
    for (const value of Object.values(finding)) {
      if (typeof value === 'string') expect(value.includes(digest!)).toBe(false);
    }
  });
});
