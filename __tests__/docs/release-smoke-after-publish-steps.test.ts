/**
 * #984: the head of docs/testing/release-smoke.md says "Run before every tag
 * push", then names the steps that run after the tag instead. An operator reads
 * that sentence to learn what is still owed once the tag is pushed, so it has
 * to name every section the checklist itself places after the publish.
 *
 * The sections are read from the checklist, not listed here: a section counts
 * when its heading or its text says "after the publish".
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const DOC = readFileSync(path.resolve(__dirname, '..', '..', 'docs', 'testing', 'release-smoke.md'), 'utf8');
const COUNT_WORDS = ['No', 'One', 'Two', 'Three', 'Four', 'Five', 'Six'];

/** The numbers of the `## N` sections that say they run after the publish. */
function sectionsAfterThePublish(): string[] {
  const numbers: string[] = [];
  for (const part of DOC.split(/^(?=## )/m)) {
    const number = /^## (\d+(?:\.\d+)?)[. ]/.exec(part)?.[1];
    if (number !== undefined && /after the publish/i.test(part)) numbers.push(number);
  }
  return numbers.sort();
}

/** The paragraph of the head, above the first section, that speaks of the tag being pushed already. */
function afterTheTagSentence(): string {
  const head = DOC.slice(0, DOC.search(/^## /m));
  const paragraphs = head.split(/\n\s*\n/).filter((p) => /after the tag/i.test(p));
  expect(paragraphs, 'the head has one paragraph about the steps after the tag').toHaveLength(1);
  return paragraphs[0].replace(/\s+/g, ' ').trim();
}

describe('release checklist head: the steps that run after the tag', () => {
  it('finds the sections the checklist places after the publish', () => {
    expect(sectionsAfterThePublish()).toEqual(['6.7', '8']);
  });

  it('names each section that runs after the publish, and no other', () => {
    const named = [...afterTheTagSentence().matchAll(/§(\d+(?:\.\d+)?)/g)].map((m) => m[1]).sort();
    expect(named).toEqual(sectionsAfterThePublish());
  });

  it('gives the count of those sections', () => {
    const sentence = afterTheTagSentence();
    const count = sectionsAfterThePublish().length;
    expect(sentence, sentence).toMatch(new RegExp(`^${COUNT_WORDS[count]} steps? run`));
    expect(sentence, sentence).not.toMatch(/\bthe one step\b/i);
  });
});
