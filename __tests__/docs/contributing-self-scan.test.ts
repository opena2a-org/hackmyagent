/**
 * #1003: `secure --ci .` on this repository reported MEDIUM SANDBOX-001
 * Container Isolation on `Dockerfile`, a path that did not exist at the root
 * (the advisory names the file its fix would create; the scanner shape is
 * pinned in __tests__/hardening/absent-subject-not-applicable.test.ts).
 *
 * The root now holds a `Dockerfile` that runs the CLI as the unprivileged
 * `node` user, so SANDBOX-001 reads a container file and SANDBOX-002 and
 * PROC-001 read a non-root USER in it. The "Scanning this repository" section
 * of CONTRIBUTING.md describes that file, and this test holds the section to
 * the tree it describes: one container file at the root, running as a user
 * other than root, two tracked Dockerfiles, both outside the npm package, and
 * the `files` list the section quotes.
 */
import { describe, it, expect } from 'vitest';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { gitFreeEnv } from '../helpers/throwaway-repo';

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const CONTRIBUTING = path.join(REPO_ROOT, 'CONTRIBUTING.md');
const SELF = '__tests__/docs/contributing-self-scan.test.ts';
// #1123: the tree checks below read the tree, not the section, so rewriting
// the section alone leaves them failing. The message names both.
const UPDATE = `update the "Scanning this repository" section of CONTRIBUTING.md and the expectation in ${SELF} that this message comes from`;

// The subjects SANDBOX-001 reads at the scanned root (checkSandboxing).
const ROOT_CONTAINER_FILES = ['Dockerfile', 'docker-compose.yml', 'docker-compose.yaml'];
const ROOT_DOCKERFILE = 'Dockerfile';
const VHS_DOCKERFILE = 'docs/vhs/docker/Dockerfile';

function section(markdown: string, heading: string): string {
  const start = markdown.indexOf(`\n## ${heading}\n`);
  if (start === -1) return '';
  const next = markdown.indexOf('\n## ', start + 1);
  return markdown.slice(start, next === -1 ? undefined : next);
}

describe('CONTRIBUTING.md records the container file the self-scan reads for SANDBOX-001', () => {
  const text = section(readFileSync(CONTRIBUTING, 'utf8'), 'Scanning this repository');

  it('has the section, naming the check, the command and each root file the check reads', () => {
    expect(text, 'CONTRIBUTING.md has no "## Scanning this repository" section').not.toBe('');
    expect(text).toContain(' secure --ci .\n');
    expect(text).toContain('`SANDBOX-001` Container Isolation');
    for (const name of ROOT_CONTAINER_FILES) expect(text).toContain(`\`${name}\``);
    expect(text).toContain(`\`${VHS_DOCKERFILE}\``);
    expect(text).toContain('`USER node`');
  });

  it('tells the reader that a container file change needs both the section and this test changed', () => {
    const prose = text.replace(/\s+/g, ' ');
    expect(prose).toContain(`\`${SELF}\` checks the tree against this section`);
    expect(prose).toContain('updates both this section and the expectations in that test.');
    expect(UPDATE).toContain('section of CONTRIBUTING.md');
    expect(UPDATE).toContain(SELF);
    expect(existsSync(path.join(REPO_ROOT, SELF))).toBe(true);
  });

  it('the root holds the Dockerfile and none of the other files SANDBOX-001 reads', () => {
    const present = ROOT_CONTAINER_FILES.filter((name) => existsSync(path.join(REPO_ROOT, name)));
    expect(present, `the container files at the root changed; ${UPDATE}`).toEqual([ROOT_DOCKERFILE]);
  });

  it('the root Dockerfile runs as the node user, which SANDBOX-002 and PROC-001 read as non-root', () => {
    const dockerfile = readFileSync(path.join(REPO_ROOT, ROOT_DOCKERFILE), 'utf8');
    const users = dockerfile
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => /^USER\s/i.test(line));
    expect(users, `the USER lines of the root Dockerfile changed; ${UPDATE}`).toEqual(['USER node']);
    // The last instruction that sets the user decides who the container runs as.
    expect(dockerfile.lastIndexOf('USER node')).toBeLessThan(dockerfile.indexOf('ENTRYPOINT'));
  });

  it('the tracked Dockerfiles are the root image and the VHS recording image', () => {
    // gitFreeEnv(): under the pre-push hook git exports GIT_DIR, which would
    // point this listing at whatever repository the hook was fired from (#348).
    const tracked = execFileSync('git', ['ls-files', '-z', '--', '*Dockerfile*', '*docker-compose*'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      env: gitFreeEnv(),
    })
      .split('\0')
      .filter(Boolean)
      .sort();
    expect(tracked, `the tracked container files changed; ${UPDATE}`).toEqual([ROOT_DOCKERFILE, VHS_DOCKERFILE].sort());
  });

  it('the npm package carries the files the section lists and neither Dockerfile', () => {
    const files: string[] = JSON.parse(readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')).files;
    expect(files, `package.json "files" changed; ${UPDATE}`).toEqual(['dist', 'README.md', 'LICENSE']);
    for (const entry of files) expect(text).toContain(`\`${entry}\``);
    for (const dockerfile of [ROOT_DOCKERFILE, VHS_DOCKERFILE]) {
      expect(files.some((entry) => dockerfile === entry || dockerfile.startsWith(`${entry}/`))).toBe(false);
    }
  });
});
