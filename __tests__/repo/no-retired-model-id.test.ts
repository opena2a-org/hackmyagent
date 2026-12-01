/**
 * Tripwire: claude-sonnet-4-5-20250929 was retired on 30 November 2026, and a
 * request naming it fails. No file under src/ may hold that id. A plain read
 * of every file, no network.
 */
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

const SRC = path.join(__dirname, '..', '..', 'src');
const RETIRED = 'claude-sonnet-4-5-20250929';

function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) return walk(p);
    return entry.isFile() ? [p] : [];
  });
}

describe('no retired model id under src/', () => {
  it(`no file under src/ holds ${RETIRED}`, () => {
    const files = walk(SRC);
    expect(files.length).toBeGreaterThan(0);
    const offenders = files
      .filter((f) => readFileSync(f).includes(RETIRED))
      .map((f) => path.relative(SRC, f));
    expect(offenders).toEqual([]);
  });
});
