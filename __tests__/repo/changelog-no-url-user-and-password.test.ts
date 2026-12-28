/**
 * No file under changelog.d/ writes out a web address with a user name and a
 * password before its host.
 *
 * A changelog entry is copied into CHANGELOG.md as written, so an example
 * address in it ends up in the root changelog of every clone. An entry says
 * such an address in words ("with a user name and a password before the
 * host") and writes the address itself without that part.
 *
 * The shape, on one line: a scheme, `://`, a user part, a `:`, a password
 * part, an `@`. The user part is one or more characters other than white
 * space, `/`, `:` and `@`; the password part is one or more characters other
 * than white space, `/` and `@`. A placeholder in angle brackets counts as a
 * part like any other text.
 *
 * A plain read of every file, no network. The sample addresses below are
 * joined from their parts, so this file holds none on a line of its own.
 */
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

const ROOT = path.join(__dirname, '..', '..');
const FRAGMENT_DIR = path.join(ROOT, 'changelog.d');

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

const address = (scheme: string, user: string, password: string, rest: string): string =>
  [scheme, '://', user, ':', password, '@', rest].join('');

describe('changelog entries write no address with a user name and a password before the host', () => {
  it('no line of any file under changelog.d/ holds one', () => {
    const files = walk(FRAGMENT_DIR);
    expect(files.map((f) => path.basename(f))).toContain('README.md');
    expect(files.length).toBeGreaterThan(1);
    const found = files.flatMap((f) =>
      hits(path.relative(ROOT, f).split(path.sep).join('/'), readFileSync(f, 'utf8')),
    );
    expect(found).toEqual([]);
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
