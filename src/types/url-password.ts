/**
 * What makes the password slot of a URL (the part of the userinfo between the
 * first colon after the user name and the at sign before the host) a reported
 * credential, a placeholder or a default.
 *
 * Two checks read these tests: SEM-CRED-001 in
 * `src/semantic/structural/credential-context.ts`, and the AST-CRED-003 finding
 * for a connection-string password in
 * `src/nanomind-core/analyzers/credential-analyzer.ts` (#538). The tests live
 * here, outside both layers, so the two checks agree on what a URL password is
 * and neither layer imports the other.
 */

import { isVisualFiller } from './credential-format.js';

/**
 * How much of a URL password must survive the drawn runs. Small on purpose:
 * `hunter2` is a real URL password, and `****` (a mask in a document) is not.
 */
const MIN_URL_PASSWORD_CORE_CHARS = 2;

/**
 * The vocabulary a placeholder may OPEN with. Deliberately the same set
 * `isNonSecretValue` (`credential-context.ts`) already uses — this gate exists
 * to stop reporting documentation, not to invent new reasons to stay quiet. An earlier draft
 * added `my`, `insert`, `enter`, `dummy` and `sample`; nothing justified them,
 * the suite stayed green without them, and `my` alone was enough to silence
 * `my-SuperSecretPassphrase` and `my_prod_db_password`.
 */
const PLACEHOLDER_WORDS = new Set(['your', 'todo', 'fixme', 'example', 'placeholder', 'change', 'replace']);

/** Longest a single word may be before it stops reading as prose. */
const MAX_PLACEHOLDER_WORD_CHARS = 12;
/** Longest the whole value may be before it stops reading as a placeholder. */
const MAX_PLACEHOLDER_CHARS = 40;
/**
 * Longest the remainder after the leading vocabulary word may be.
 *
 * Short words are not enough on their own: `your-abc-def-ghi-jkl-mno-pqr` is
 * 23 characters of lowercase payload — around 155 bits — and every one of its
 * words clears the per-word bound. Inserting a single separator into a shouted
 * blob (`YOUR_KJHGFDSAQWE_RTYUIOPZXC`) does the same thing.
 *
 * Measured separation on this file's own fixtures: the longest payload any
 * suppressed placeholder carries is 15 (`CHANGE_ME_NOW_OR_ELSE`), and the
 * shortest payload of a secret found this way is 23. 18 sits between them with
 * margin on both sides.
 */
const MAX_PLACEHOLDER_PAYLOAD_CHARS = 18;

/**
 * All lowercase, or all uppercase. Placeholders are written in one case —
 * `your-password-here`, `YOUR_PASSWORD`. Mixed case is how secrets are written,
 * and it is the signal that survives when an attacker or a careless developer
 * borrows the vocabulary.
 */
function hasUniformCase(value: string): boolean {
  return value === value.toLowerCase() || value === value.toUpperCase();
}

/**
 * Is this URL password documentation rather than a leaked secret?
 *
 * Narrow on purpose, and local on purpose. The password slot of a connection
 * string carries no key to corroborate it — unlike every caller of
 * `isNonSecretValue`, where a SECRET_KEY_PATTERN key already asserted "secret"
 * and the value only has to veto. So the value must be shaped like a
 * placeholder, not merely open with the vocabulary:
 *
 *   1. An angle-bracket template whose body is single-cased AND made of words:
 *      `<password>`, `<YOUR_PASSWORD>`. Case alone was not enough — it let a
 *      pair of brackets launder `<vendorkey-aaaabbbbccccdddd>`, and a lowercase
 *      hex digest or an uppercase base32 secret is single-cased by
 *      construction — so the body is word-bounded too.
 *   2. A vocabulary word, optionally continued by short same-case words joined
 *      with `-` or `_`, within a per-word, a payload and an overall bound.
 *      All three are load-bearing: short words alone still admit
 *      `your-abc-def-ghi-jkl-mno-pqr`.
 *
 * What that buys, each verified against the previous build:
 *
 *   your-password-here            placeholder   (suppressed)
 *   YOUR_PASSWORD                 placeholder   (suppressed)
 *   your-8Kd9fLm2QpXv7Zr4Nt6Bw1Hs secret, mixed case
 *   your-KdfLmQpXvZrNtBwHs        secret, mixed case — the digit-free form
 *   your_KJHGFDSAQWERTYUIOPZXC    secret, one 25-character "word"
 *   examplePassw0rd!              secret, mixed case and no separator
 *   change                        an imperative a user could have typed
 *
 * Anything not matched here is treated as a real credential. That direction is
 * deliberate: a false positive on a placeholder costs a user one suppression,
 * a false negative on a live database password costs them the database.
 */
export function isPlaceholderUrlPassword(password: string): boolean {
  const trimmed = password.trim();
  if (!trimmed || trimmed.length > MAX_PLACEHOLDER_CHARS) return false;

  // Masks written over a value that was removed. Whole token only:
  // `xREDACTEDx` is a password that happens to contain the word.
  if (trimmed === 'REDACTED' || /^x{8,}$/i.test(trimmed)) return true;

  const angle = /^<([A-Za-z][A-Za-z0-9 _-]*)>$/.exec(trimmed);
  if (angle) {
    const body = angle[1];
    if (!hasUniformCase(body)) return false;
    // Brackets are not a suppression primitive. Case alone let a pair of them
    // launder any single-cased secret — `<vendorkey-aaaabbbbccccdddd>`,
    // `<deadbeefcafebabe0123456789ab>`, `<GHP-ABCDEFGHIJKLMNOPQRSTUV>` — and
    // lowercase hex digests and uppercase base32 secrets are single-cased by
    // construction, so that is most of the shapes that matter. The bodies this
    // branch exists for are words: `password` and `PASSWORD` are 8 characters,
    // the laundered secrets 16 to 28.
    //
    // Vocabulary cannot be required here — `<password>` is the MongoDB Atlas
    // docs string this whole gate was written for.
    return body.split(/[-_ ]/).every((w) => w.length > 0 && w.length <= MAX_PLACEHOLDER_WORD_CHARS);
  }

  if (!hasUniformCase(trimmed)) return false;

  const words = trimmed.toLowerCase().split(/[-_]/);
  if (!PLACEHOLDER_WORDS.has(words[0])) return false;
  // `change` and `replace` only introduce a placeholder when they lead a phrase
  // (`change-me`, `replace-with-your-key`). Alone they are imperatives someone
  // could plausibly have typed as an actual password.
  if (words.length === 1 && (words[0] === 'change' || words[0] === 'replace')) return false;
  if (trimmed.length - words[0].length > MAX_PLACEHOLDER_PAYLOAD_CHARS) return false;
  return words.slice(1).every(
    (w) =>
      w.length > 0 &&
      w.length <= MAX_PLACEHOLDER_WORD_CHARS &&
      /^[a-z]+$/.test(w) &&
      // A hex run is a digest, not prose. `your_deadbeefcafe` clears every
      // length bound — twelve lowercase letters, one word — and is still a
      // secret. `password`, `credentials`, `here`, `token` are not hex.
      !/^[0-9a-f]{8,}$/.test(w),
  );
}

/**
 * URL passwords that are the dictionary defaults themselves (#556). Matched as
 * the whole token after trimming, case-insensitively — `password-8f3Kq` and
 * `changeme-prod` are real passwords that contain the word.
 *
 * Reported, not suppressed: a service deployed with one of these accepts the
 * first password anyone tries. On a local or placeholder host (see
 * `isLocalOrPlaceholderHost`) the value is documentation, so it is reported at
 * `low`, which neither caps the score nor fails the run. On any other host it
 * keeps the file's severity: a guessable password on a deployed host is
 * credential exposure. `default`, `none`, `null`, `true` and numeric passwords
 * are deliberately not here and keep the file's severity.
 */
const DEFAULT_URL_PASSWORDS = new Set(['password', 'changeme']);

export function isDefaultUrlPassword(password: string): boolean {
  return DEFAULT_URL_PASSWORDS.has(password.trim().toLowerCase());
}

/** Reserved second-level names (RFC 2606): the name and every subdomain. */
const RESERVED_EXAMPLE_DOMAINS = ['example.com', 'example.net', 'example.org'];
/** Reserved and local-only top-level names (RFC 2606, RFC 6761, RFC 6762). */
const RESERVED_TLDS = ['example', 'test', 'invalid', 'localhost', 'local'];

/**
 * True when a URL's host is loopback, a reserved documentation or local-only
 * name, or a single-label service name such as `db` (a compose or cluster
 * alias that does not resolve on the internet). `hostPart` is the URL text
 * after the `@`: host, optional port, optional path.
 */
export function isLocalOrPlaceholderHost(hostPart: string): boolean {
  let host = hostPart.split('/')[0].toLowerCase();
  if (host === '::1' || host === '[::1]' || host.startsWith('[::1]:')) return true;
  host = host.replace(/:\d+$/, '').replace(/\.$/, '');
  if (!host) return false;

  if (host === 'localhost') return true;
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4) {
    return ipv4[1] === '127' && ipv4.slice(2).every((octet) => Number(octet) <= 255);
  }

  if (RESERVED_EXAMPLE_DOMAINS.some((d) => host === d || host.endsWith(`.${d}`))) return true;
  const labels = host.split('.');
  if (labels.length > 1 && RESERVED_TLDS.includes(labels[labels.length - 1])) return true;

  return labels.length === 1 && /[a-z]/.test(host);
}

/**
 * True when SEM-CRED-001 reports this URL password at the file's severity, as
 * "Password embedded in URL": the value tests of `detectUrlPasswords`
 * (`credential-context.ts`) in the same order, for a caller that has matched
 * the URL itself. `hostPart` is the URL text after the `@`.
 */
export function isReportedUrlPassword(password: string, hostPart: string): boolean {
  if (password.startsWith('$')) return false;
  if (password.length < 3) return false;
  if (isPlaceholderUrlPassword(password)) return false;
  if (isVisualFiller(password, MIN_URL_PASSWORD_CORE_CHARS)) return false;
  return !(isDefaultUrlPassword(password) && isLocalOrPlaceholderHost(hostPart));
}
