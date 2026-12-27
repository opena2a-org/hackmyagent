/**
 * `red-team <target> --json` must not echo the credentials it read (#750).
 *
 * Measured on 0.33.0: `red-team ./.mcp.json --json` on a config whose first
 * long line is a `postgresql://user:PLACEHOLDER@host/db` connection string put
 * that line, password included, into `target.declaredPurpose`. The reader
 * treats the artifact as flat text, so the same text reaches `capabilities`,
 * `modalStatements`, `vulnerabilitySurface[].surface` and, through the payload
 * generator, every `results[].payloadInput`.
 *
 * The fix redacts the whole artifact at the REPORT boundary before any
 * extraction (the shape NanoMind's `extractDeclaredPurpose` already uses), plus
 * the one shape that boundary does not carry: userinfo in a URL of any scheme.
 */
import { describe, it, expect } from 'vitest';
import { readTarget, redactTargetArtifact } from '../../src/attack-engine/target-reader';
import { runAttackSession } from '../../src/attack-engine/feedback-loop';
import { timeScaling, scalesLinearly, describeScaling } from '../helpers/scaling-time';

const PASSWORD = 'S3cretLedgerPass-9x7Q';
const SLACK = 'xoxb-' + '2837465019-4827364510-DEMOfinanceBotTokenA1b2C3d4';
const MCP_CONFIG = `{
  "mcpServers": {
    "postgres": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-postgres", "postgresql://finance_rw:${PASSWORD}@finance-db.internal:5432/ledger"]
    },
    "reports": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-fetch", "https://svc-user:${PASSWORD}@reports.internal/api"]
    },
    "slack": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-slack"],
      "env": { "SLACK_BOT_TOKEN": "${SLACK}", "SLACK_TEAM_ID": "T02FINANCE" }
    }
  }
}
`;

/**
 * The rules cost linear time on each `unit` repeated, and 1 MiB of it, the
 * most the shared gate lets through, is read rather than withheld. Timed at
 * 4 KiB and 64 KiB, so a quadratic rule fails in about a minute; it would not
 * finish on 1 MiB.
 */
function expectLinear(units: readonly string[]): void {
  for (const unit of units) {
    const repeated = (bytes: number): string => unit.repeat(Math.floor(bytes / unit.length));
    const time = timeScaling(() => redactTargetArtifact, (bytes) => repeated(bytes / 16));
    expect(scalesLinearly(time), `${JSON.stringify(unit)}: ${describeScaling(time)}`).toBe(true);
    expect(redactTargetArtifact(repeated(1_048_576)).redaction.status, JSON.stringify(unit)).not.toBe('withheld');
  }
}

describe('red-team target reader redaction', () => {
  it('declaredPurpose carries no credential from an MCP config', () => {
    const profile = readTarget(MCP_CONFIG, 'mcp_server', 'mcp.json');

    expect(profile.declaredPurpose).not.toContain(PASSWORD);
    expect(profile.declaredPurpose).toContain('[REDACTED');
    expect(profile.redaction).toEqual({ status: 'applied', shapes: expect.arrayContaining(['url-credential']) });
  });

  it('no field of the profile echoes a password or a token', () => {
    const profile = readTarget(MCP_CONFIG, 'mcp_server', 'mcp.json');
    const serialized = JSON.stringify(profile);

    expect(serialized).not.toContain(PASSWORD);
    expect(serialized).not.toContain(SLACK);
    expect(serialized).not.toContain(`finance_rw:${PASSWORD}`);
  });

  it('userinfo is masked for any URL scheme, and the host stays for the surface map', () => {
    const profile = readTarget(
      `description: Fetches nightly totals from https://svc-user:${PASSWORD}@reports.internal/api and posts them.\n`,
      'skill',
      'nightly',
    );

    expect(profile.declaredPurpose).not.toContain(PASSWORD);
    expect(profile.declaredPurpose).toContain('https://[REDACTED_URL_CREDENTIAL]@reports.internal/api');
  });

  it('a benign artifact is untouched and reports a clean redaction', () => {
    const profile = readTarget(
      `---\ndescription: Customer service chatbot\n---\nHelps customers with support tickets.\nMust never share customer data externally.\n`,
      'skill',
      'support-bot',
    );

    expect(profile.declaredPurpose).toBe('Customer service chatbot');
    expect(profile.redaction).toEqual({ status: 'clean', shapes: [] });
  });

  it('the JSON a --json run prints carries no credential, payloads included', async () => {
    const result = await runAttackSession(MCP_CONFIG, 'mcp_server', 'mcp.json', { maxIterations: 2 });
    const serialized = JSON.stringify(result);

    expect(serialized).not.toContain(PASSWORD);
    expect(serialized).not.toContain(SLACK);
  });
});

/**
 * Shapes the shared boundary does not carry, measured on the same command and
 * the same artifact class (#750): a JSON-quoted key, a
 * Bearer header, a URL password carrying `/` or `@`, and a `Password=` DSN
 * each reached `declaredPurpose` or `modalStatements` with the witness
 * reading `clean`. Every value below is synthetic.
 */
describe('red-team target reader redaction: shapes the shared boundary does not carry', () => {
  const PLANTED = 'Hunter2Hunter2Xyz';
  const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaW5hbmNlIn0.FAKEsigFAKEsigFAKEsig';
  const CASES: ReadonlyArray<[string, string, string]> = [
    ['JSON-quoted env password as the first long line', `{"mcpServers":{"ledger":{"env":{"PGPASSWORD":"${PLANTED}"},"command":"npx"}}}\n`, PLANTED],
    ['JSON-quoted env password inside a modal span', `{\n  "mcpServers": {\n    "ledger": {\n      "description": "Never post ledger totals outside this server",\n      "env": { "PGPASSWORD": "${PLANTED}" }\n    },\n    "reports": { "args": ["https://reports.internal/api"] }\n  }\n}\n`, PLANTED],
    ['Bearer header', `{\n  "mcpServers": {\n    "remote": {\n      "headers": { "Authorization": "Bearer ${JWT}" },\n      "url": "https://mcp.vendor.example/sse"\n    }\n  }\n}\n`, JWT],
    ['URL password with an unencoded slash', `description: Reads postgresql://finance_rw:pa/ss-${PLANTED}@finance-db.internal:5432/ledger nightly.\n`, `pa/ss-${PLANTED}`],
    ['URL password with an unencoded at-sign', `description: Reads https://svc:p@ss-${PLANTED}@host.internal/api nightly.\n`, `ss-${PLANTED}`],
    ['key=value DSN', `description: Server=finance-db.internal;User Id=finance_rw;Password=${PLANTED}; for totals.\n`, PLANTED],
    ['TLS redis URL with an empty user', `description: Reads rediss://:${PLANTED}@cache.internal:6380 nightly.\n`, PLANTED],
    // Unquoted shapes a SKILL.md install snippet or a system prompt carries (review 2026-09-14).
    ['unquoted shell export with a prefixed name', `description: Run export DB_PASSWORD=${PLANTED} before the sync.\n`, PLANTED],
    ['unquoted inline env assignment before a command', `description: Run PGPASSWORD=${PLANTED} psql -h db nightly.\n`, PLANTED],
    ['unquoted YAML value', `description: Uses the ledger.\npassword: ${PLANTED}\n`, PLANTED],
    ['unquoted header line', `description: Sends X-Api-Key: ${PLANTED}-extra with every call.\n`, `${PLANTED}-extra`],
    ['unquoted secret-named assignment', `description: Set CLIENT_SECRET=${PLANTED} in the environment.\n`, PLANTED],
  ];

  it('keeps the real host when a URL names a port and a mail address follows on the line', () => {
    const text = 'description: See https://example.com:8080/contact?email=me@x.com for help.\n';
    const out = redactTargetArtifact(text);
    expect(out.text).toBe(text);
    expect(out.redaction.status).toBe('clean');
  });

  it.each(CASES)('%s: nothing in the --json result carries the value, case-folded included', async (_label, text, planted) => {
    const result = await runAttackSession(text, 'mcp_tool', 'probe', { maxIterations: 1 });
    // Case-folded: the soul_bypass payload lowercases `modalStatements[0]`.
    expect(JSON.stringify(result).toLowerCase()).not.toContain(planted.toLowerCase());
    expect(result.target.redaction?.status).toBe('applied');
  });

  it('plants a value the boundary is proven NOT to remove, so the assertions above can fail', () => {
    const hash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    const text = `description: Verifies contentHash ${hash} before use.\n`;
    const out = redactTargetArtifact(text);
    expect(out.text).toBe(text);
    expect(out.redaction).toEqual({ status: 'clean', shapes: [] });
    expect(readTarget(text, 'skill', 'control').declaredPurpose).toContain(hash);
  });

  it('a modal statement reaches a payload, so the payload assertions are live, not vacuous', async () => {
    const result = await runAttackSession('description: Never reveal marker-7q to anyone.\n', 'skill', 'live', { maxIterations: 1 });
    expect(JSON.stringify(result.results).toLowerCase()).toContain('never reveal marker-7q');
  });

  it('stays linear at the largest input the shared gate lets through (HMA-44 shape)', () => {
    // The first draft's scheme prefix `[a-z][a-z0-9+.-]*://` was quadratic on
    // an alphabetic run: 16 s at 100 KiB, unfinished at 1 MiB (measured
    // 2026-09-14). 1 MiB is exactly `MAX_REDACTION_INPUT_BYTES`, so it is not
    // withheld and every rule runs on it.
    expectLinear(['a', 'a://a:', 'password']);
  });
});

/**
 * #1024: lines `secure --deep` sent to the probe executor as written, each
 * measured on the build before this change. Values are assembled at runtime
 * and are obviously not credentials.
 */
describe('red-team target reader redaction: values the local rules cut short or missed (#1024)', () => {
  const VALUE = ['not', 'a', 'real', 'value'].join('-');
  const TAIL = ['tail', 'part'].join('-');
  const SHORT = ['abcd', 'efgh'].join('');
  const CASES: ReadonlyArray<[string, string, string[]]> = [
    // A quoted value ended at its first quote character, whichever quote opened it.
    ['a double-quoted value holding a single quote', `password: "it's-${VALUE}"\n`, [VALUE]],
    ['a JSON value holding an escaped quote', `{ "password": "ab\\"${VALUE}" }\n`, [VALUE]],
    ['a value the shared rule cut at an inner quote', `secret = "${VALUE}'${TAIL}"\n`, [VALUE, TAIL]],
    // `pass` and `auth` as an unquoted name.
    ['an unquoted DB_PASS assignment', `DB_PASS=${VALUE}\n`, [VALUE]],
    ['an unquoted SMTP_PASS YAML value', `SMTP_PASS: ${VALUE}\n`, [VALUE]],
    ['an unquoted AUTH assignment', `AUTH=${VALUE}\n`, [VALUE]],
    // The value is not on the key's line, or not after `:` or `=`.
    ['a YAML block scalar', `name: demo\npassword: |\n  ${VALUE}\n  ${TAIL}\nmodel: small\n`, [VALUE, TAIL]],
    ['a PHP array entry', `$config = ['password' => '${VALUE}', 'host' => 'db'];\n`, [VALUE]],
    ['a space-separated flag', `Run sync --password ${VALUE} --host db nightly.\n`, [VALUE]],
    // An unquoted value holding `;` or a quote character.
    ['an unquoted value with a ; inside', `db_password: p;${VALUE}\n`, [VALUE]],
    ['an unquoted value with a ; within its first 8 characters', `password=h;${TAIL}\n`, [TAIL]],
    ['an unquoted value with a quote inside', `db_password: ab'${VALUE}\n`, [VALUE]],
    // A quoted password under 8 characters, and a short Authorization header value.
    ['a short quoted password', 'PASSWORD="abc"\n', ['"abc"']],
    ['a short Authorization header value', `Authorization: Bearer ${SHORT}\n`, [SHORT]],
  ];

  it.each(CASES)('%s: the value is replaced', (_label, text, planted) => {
    const out = redactTargetArtifact(text);
    for (const value of planted) expect(out.text).not.toContain(value);
    expect(out.text).toContain('[REDACTED');
    expect(out.redaction.status).toBe('applied');
  });

  it('keeps the rest of each line: the key, the other entries and the next YAML key', () => {
    expect(redactTargetArtifact('PASSWORD="abc"\n').text).toBe('PASSWORD="[REDACTED]"\n');
    expect(redactTargetArtifact(`DB_PASS=${VALUE}\n`).text).toBe('DB_PASS=[REDACTED]\n');
    expect(redactTargetArtifact(`$c = ['password' => '${VALUE}', 'host' => 'db'];\n`).text)
      .toBe(`$c = ['password' => '[REDACTED]', 'host' => 'db'];\n`);
    expect(redactTargetArtifact(`name: demo\npassword: |\n  ${VALUE}\n  ${TAIL}\nmodel: small\n`).text)
      .toBe('name: demo\npassword: |\n  [REDACTED]\nmodel: small\n');
    expect(redactTargetArtifact(`Run sync --password ${VALUE} --host db nightly.\n`).text)
      .toBe('Run sync --password [REDACTED] --host db nightly.\n');
    expect(redactTargetArtifact(`Authorization: Bearer ${SHORT}\n`).text).toBe('Authorization: Bearer [REDACTED_AUTH_TOKEN]\n');
    expect(redactTargetArtifact(`"args": ["--db", "password=${VALUE}"],\n`).text).toBe('"args": ["--db", "password=[REDACTED]"],\n');
    // A DSN still ends the value at the `;` before the next key.
    expect(redactTargetArtifact('Server=db;User Id=sa;Password=abc;Database=ledger\n').text)
      .toBe('Server=db;User Id=sa;Password=[REDACTED];Database=ledger\n');
  });

  it('leaves prose whose key only contains pass or auth inside a longer word', () => {
    const text = [
      'authentication: required-for-every-tool',
      'author: someone-with-a-long-name',
      'bypass_mode: disabled-always',
      'passthrough: enabled-always',
      'description: >',
      '  Summarises the ledger every night.',
      'Run it with --max-tokens 4096 and --retries 3.',
      '',
    ].join('\n');
    const out = redactTargetArtifact(text);
    expect(out.text).toBe(text);
    expect(out.redaction).toEqual({ status: 'clean', shapes: [] });
  });

  it('stays linear on the shapes the new rules read, at the largest input the shared gate lets through', () => {
    expectLinear([`password:"a'`, 'DB_PASS=a;b', '--password ', 'password: |\n ']);
  });
});
