/**
 * #546 — a tree whose one hazardous `.js` file sits behind benign padding, for
 * the per-extension file cap of the NEMO source checks.
 *
 * `checkNemoClawPatterns` in src/hardening/scanner.ts walks the target and
 * keeps the first `MAX_FILES_PER_LAYER` (200) `.js`/`.ts` files in walk order.
 * The walk lists each directory with `fs.readdir`, so the order is the one
 * `fs.readdirSync` gives here. The tree is flat on purpose: every file is a
 * direct child of the root, so the walk order is exactly that one listing.
 *
 * Which name the listing puts last is a property of the filesystem, not of
 * the names, so the hazard is not given a name that is hoped to sort last.
 * Every file is first written as padding, the root is listed, and the hazard
 * is written into the last entry. Overwriting a file's content does not move
 * it in its directory, so the listing the scan takes is the one read here.
 *
 * With `padding` = 199 the tree holds 200 `.js` files and the cap reads all of
 * them. With `padding` = 200 it holds 201 and the one the cap leaves out is
 * the hazard. Nothing else differs between the two trees.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';

/** `MAX_FILES_PER_LAYER` in src/hardening/scanner.ts. */
export const NEMO_FILE_CAP = 200;

/** The check that reports `HAZARD_SOURCE`, and the severity it reports it at. */
export const HAZARD_CHECK_ID = 'NEMO-005';
export const HAZARD_SEVERITY = 'critical';
/** The line of `HAZARD_SOURCE` the finding cites. */
export const HAZARD_LINE = 3;

/** exec() with a template literal that interpolates a parameter. */
export const HAZARD_SOURCE = [
  "const { exec } = require('child_process');",
  'module.exports = function run(name) {',
  '  exec(`ls ${name}`);',
  '};',
  '',
].join('\n');

function paddingSource(index: number): string {
  return `module.exports = function add${index}(a, b) { return a + b; };\n`;
}

export interface FileCapFixture {
  /** The hazardous file, relative to the root. */
  hazard: string;
  /** Every `.js` file in the tree, in the order the root lists them. */
  listing: string[];
}

/**
 * Write `padding` benign `.js` files and one hazardous `.js` file, plus a
 * `package.json`, into the empty directory `root`. The hazard is the last
 * `.js` file in the root's listing.
 */
export function writeFileCapFixture(root: string, padding: number): FileCapFixture {
  if (fs.readdirSync(root).length !== 0) throw new Error(`${root} is not empty`);
  fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ name: 'file-cap-fixture', version: '1.0.0' }));
  const width = String(padding).length;
  for (let i = 0; i <= padding; i++) {
    fs.writeFileSync(path.join(root, `m${String(i).padStart(width, '0')}.js`), paddingSource(i));
  }
  const listing = fs
    .readdirSync(root, { withFileTypes: true })
    .filter((e) => e.isFile() && e.name.endsWith('.js'))
    .map((e) => e.name);
  const hazard = listing[listing.length - 1];
  fs.writeFileSync(path.join(root, hazard), HAZARD_SOURCE);
  return { hazard, listing };
}
