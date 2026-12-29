/**
 * No file under changelog.d/ or changelog/ writes out a web address with a user name and a
 * password before its host.
 *
 * A release keeps the text of a changelog entry as written, so an example
 * address in it ends up in every clone. An entry says
 * such an address in words ("with a user name and a password before the
 * host") and writes the address itself without that part.
 *
 * The shape, on one line: a scheme, `://`, a user part, a `:`, a password
 * part, an `@`. The user part is one or more characters other than white
 * space, `/`, `:` and `@`; the password part is one or more characters other
 * than white space, `/` and `@`. A placeholder in angle brackets counts as a
 * part like any other text.
 *
 * A release moves every entry to changelog/X.Y.Z/ and leaves README.md alone
 * in changelog.d/. The read holds then too: it asks for README.md and for no
 * count of entries, and it reads the released files where they are.
 *
 * A plain read of every file, no network. The sample addresses below are
 * joined from their parts, so this file holds none on a line of its own.
 */
import { describe, it, expect } from 'vitest';
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { tempDir } from '../helpers/temp-dir';

const ROOT = path.join(__dirname, '..', '..');
const FRAGMENT_DIR = path.join(ROOT, 'changelog.d');
const RELEASES_DIR = path.join(ROOT, 'changelog');

const USER_AND_PASSWORD_BEFORE_HOST = /[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@/;

function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) return walk(p);
    return entry.isFile() ? [p] : [];
  });
}

/** `<file>:<line number>` for every line of `text` that holds the shape. */
function hits(file: string, text: string): string[] {
  return text
    .split('\n')
    .map((line, i) => (USER_AND_PASSWORD_BEFORE_HOST.test(line) ? `${file}:${i + 1}` : null))
    .filter((hit): hit is string => hit !== null);
}

/** The hits of every file under `dir`, each named by its path below `base`. */
function hitsUnder(dir: string, base: string): string[] {
  return walk(dir).flatMap((f) =>
    hits(path.relative(base, f).split(path.sep).join('/'), readFileSync(f, 'utf8')),
  );
}

const address = (scheme: string, user: string, password: string, rest: string): string =>
  [scheme, '://', user, ':', password, '@', rest].join('');

describe('changelog entries write no address with a user name and a password before the host', () => {
  it('no line of any file under changelog.d/ holds one', () => {
    const files = walk(FRAGMENT_DIR);
    expect(files.map((f) => path.basename(f))).toContain('README.md');
    expect(hitsUnder(FRAGMENT_DIR, ROOT)).toEqual([]);
  });

  it('no line of any released entry under changelog/ holds one', () => {
    expect(existsSync(RELEASES_DIR) ? hitsUnder(RELEASES_DIR, ROOT) : []).toEqual([]);
  });

  it('the folder a release leaves, README.md alone, holds none', () => {
    const dir = tempDir('changelog-released-');
    copyFileSync(path.join(FRAGMENT_DIR, 'README.md'), path.join(dir, 'README.md'));
    expect(walk(dir).map((f) => path.basename(f))).toEqual(['README.md']);
    expect(hitsUnder(dir, dir)).toEqual([]);
  });

  it('an entry added beside README.md, or in a folder below it, is read', () => {
    const dir = tempDir('changelog-entry-');
    const line = address('https', 'user', 'secret', 'host.example/org/repo.git');
    copyFileSync(path.join(FRAGMENT_DIR, 'README.md'), path.join(dir, 'README.md'));
    writeFileSync(path.join(dir, 'entry.md'), `### Fixed\n\n- A remote such as \`${line}\`.\n`);
    mkdirSync(path.join(dir, 'below'));
    writeFileSync(path.join(dir, 'below', 'entry.md'), `${line}\n`);
    expect(hitsUnder(dir, dir).sort()).toEqual(['below/entry.md:1', 'entry.md:3']);
  });

  it.each([
    ['a user name and a password', address('https', 'user', 'secret', 'host.example/org/repo.git')],
    ['placeholders in angle brackets', address('https', '<user>', '<token>', '<host>/<org>/<repo>')],
    ['a database scheme and a port', address('postgres', 'admin', '<password>', 'db.example.com:5432/app')],
    ['a `?` in the password', address('https', '<user>', '123?<rest>', 'host.example/repo.git')],
    ['a `:` in the password', address('https', 'user', 'a:b', 'host.example/repo.git')],
    ['a `\\` before the user name', address('http', '\\<user>', '<password>', '<host>/<file>')],
    ['a `%40` in the user name', address('https', '<name>%40<domain>', '<token>', 'host.example/repo')],
    ['a transport prefix', `https::${address('https', '<user>', '<token>', 'host.example/repo.git')}`],
    ['an address inside a sentence', `- A remote such as \`${address('ssh', 'u', 'p', 'h')}\` was sent.`],
    ['a scheme with a digit, a plus and a dot', address('git+ssh2.x', 'user', 'secret', 'host.example')],
  ])('the reading finds a line with %s', (_what, line) => {
    expect(hits('sample.md', `first line\n${line}\nlast line`)).toEqual(['sample.md:2']);
  });

  it.each([
    ['an address with no user name or password', '`https://gitlab.com/org/repo.git`'],
    ['a host and a port', '`http://localhost:3000/v1/chat/completions`'],
    ['a user name alone', '`ssh://git@github.com/org/repo.git`'],
    ['an scp-style remote', '`git@github.com:org/repo.git`'],
    ['a masked user part', '`https://***@gitlab.com/<org>/<repo>.git`'],
    ['an `@` in the path', '`https://registry.example:8443/@scope/name`'],
    ['the parts named in words', 'an `https://` URL with a user name and a password before the host'],
  ])('the reading passes a line with %s', (_what, line) => {
    expect(hits('sample.md', line)).toEqual([]);
  });
});
