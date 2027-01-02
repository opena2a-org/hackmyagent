/**
 * The AST-CRED-003 row of a 40- or 64-character hexadecimal value that a
 * credential word names (#1232, #1090).
 *
 * Each case writes one file, scans its folder the way `secure` scans it, with
 * no flag, setting or ignore file, and holds the exact rows: one HIGH, in that
 * file, on the line the value stands on. The credential word stands in the
 * name the value is assigned to, in the key it stands under, in the `name`
 * field or the name cell beside it, or in the name of the map or list that
 * holds it. Every case is run at both widths.
 *
 * No value here is a credential: each is cut from the hash of a label at run
 * time. Directories come from `tempDir()`.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tempDir } from '../helpers/temp-dir';
import { HardeningScanner } from '../../src/hardening/scanner';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';

const WIDTHS = [40, 64] as const;

/** `n` lowercase hex characters, the same on every run. */
const hex = (n: number, label: string): string =>
  createHash('sha512').update(`named:${label}`).digest('hex').slice(0, n);

type Row = [severity: string, file: string | undefined, line: number | undefined];

/** The failing AST-CRED-003 rows of one file: the static checks, then the semantic pass over them. */
async function rows(file: string, content: string): Promise<Row[]> {
  const dir = tempDir('hma-hex-named-');
  fs.writeFileSync(path.join(dir, file), content, 'utf-8');
  const statics = await new HardeningScanner().scan({ targetDir: dir });
  const { mergedFindings } = await runNanoMindScan(dir, statics.findings, statics.projectType);
  return mergedFindings
    .filter(f => !f.passed && f.checkId === 'AST-CRED-003')
    .map((f): Row => [f.severity, f.file, f.line]);
}

/** The 1-based line `value` stands on. */
const lineOf = (content: string, value: string): number =>
  content.slice(0, content.indexOf(value)).split('\n').length;

/** What is held, the file it is written in, and the file's text around the value. */
type Case = [name: string, file: string, content: (value: string) => string];

const lines = (...text: string[]): string => [...text, ''].join('\n');

const py = (name: string, ...body: string[]): Case => [`${name}, in Python`, 'auth.py', v => lines(...body).replace('HEX', v)];
const ts = (name: string, ...body: string[]): Case => [`${name}, in TypeScript`, 'auth.ts', v => lines(...body).replace('HEX', v)];
const go = (name: string, ...body: string[]): Case => [
  `${name}, in Go`,
  'auth.go',
  v => lines('package auth', '', ...body).replace('HEX', v),
];
const json = (name: string, ...body: string[]): Case => [`${name}, in JSON`, 'config.json', v => lines(...body).replace('HEX', v)];
const yaml = (name: string, ...body: string[]): Case => [`${name}, in YAML`, 'config.yaml', v => lines(...body).replace('HEX', v)];
const env = (name: string, ...body: string[]): Case => [`${name}, in .env`, '.env', v => lines(...body).replace('HEX', v)];
const md = (name: string, ...body: string[]): Case => [`${name}, in Markdown`, 'settings.md', v => lines(...body).replace('HEX', v)];

const NAMED: Case[] = [
  // An assignment.
  py('api_token assigned', 'api_token = "HEX"'),
  ts('apiToken assigned', "export const apiToken = 'HEX';"),
  go('apiToken assigned with var', 'var apiToken = "HEX"'),
  go('apiToken assigned with :=', 'func load() string {', '\tapiToken := "HEX"', '\treturn apiToken', '}'),

  // A key.
  json('the key apiToken', '{', '  "apiToken": "HEX"', '}'),
  json('the key client_secret on one line', '{"client_secret":"HEX"}'),
  yaml('the key api_token', 'api_token: HEX'),
  yaml('the key password, quoted', 'password: "HEX"'),

  // A .env line.
  env('API_TOKEN', 'API_TOKEN=HEX'),
  env('API_SECRET, quoted', 'API_SECRET="HEX"'),
  env('API_TOKEN, exported', 'export API_TOKEN=HEX'),

  // A name-and-value pair.
  yaml('name: API_TOKEN with its value', 'env:', '  - name: API_TOKEN', '    value: HEX'),
  yaml('name: DB_PASSWORD with its value, quoted', 'env:', '  - name: DB_PASSWORD', '    value: "HEX"'),
  yaml('name: API_TOKEN with its value, on one line', 'env:', '  - { name: API_TOKEN, value: HEX }'),

  // A joined lower-case name.
  py('authtoken assigned', 'authtoken = "HEX"'),
  py('secretkey assigned', 'secretkey = "HEX"'),
  ts('authtoken assigned', "export const authtoken = 'HEX';"),
  go('authtoken assigned', 'var authtoken = "HEX"'),
  json('the key secretkey', '{', '  "secretkey": "HEX"', '}'),
  yaml('the key authtoken', 'authtoken: HEX'),
  env('authtoken', 'authtoken=HEX'),

  // A name that also holds the tokenize word.
  py('tokenizer_secret assigned', 'tokenizer_secret = "HEX"'),
  py('tokenize_api_key assigned', 'tokenize_api_key = "HEX"'),
  ts('tokenizerToken assigned', "export const tokenizerToken = 'HEX';"),
  go('tokenizerPassword assigned', 'var tokenizerPassword = "HEX"'),
  json('the key tokenizer_api_key', '{', '  "tokenizer_api_key": "HEX"', '}'),
  yaml('the key tokenizer_token', 'tokenizer_token: HEX'),
  env('TOKENIZER_SECRET', 'TOKENIZER_SECRET=HEX'),
];

const NAMED_BELOW_ANOTHER: Case[] = [
  py('api_token on the line after retries', 'retries = 3', 'api_token = "HEX"'),
  py('authtoken on the line after retries', 'retries = 3', 'authtoken = "HEX"'),
  py('tokenizer_secret on the line after retries', 'retries = 3', 'tokenizer_secret = "HEX"'),
  ts('apiToken on the line after revision', "export const revision = 'main';", "export const apiToken = 'HEX';"),
  ts('authtoken on the line after revision', "export const revision = 'main';", "export const authtoken = 'HEX';"),
  ts('tokenizerToken on the line after revision', "export const revision = 'main';", "export const tokenizerToken = 'HEX';"),
  go('apiToken on the line after retries', 'var retries = 3', 'var apiToken = "HEX"'),
  go('apiToken assigned with := on the line after retries', 'func load() string {', '\tretries := 3', '\tapiToken := "HEX"', '\treturn apiToken', '}'),
  go('authtoken on the line after retries', 'var retries = 3', 'var authtoken = "HEX"'),
  go('tokenizerPassword on the line after retries', 'var retries = 3', 'var tokenizerPassword = "HEX"'),
  json('the key apiToken on the line after region', '{', '  "region": "eu",', '  "apiToken": "HEX"', '}'),
  json('the key secretkey on the line after region', '{', '  "region": "eu",', '  "secretkey": "HEX"', '}'),
  json('the key tokenizer_api_key on the line after region', '{', '  "region": "eu",', '  "tokenizer_api_key": "HEX"', '}'),
  yaml('the key api_token on the line after region', 'region: eu', 'api_token: HEX'),
  yaml('the key authtoken on the line after region', 'region: eu', 'authtoken: HEX'),
  yaml('the key tokenizer_token on the line after region', 'region: eu', 'tokenizer_token: HEX'),
  yaml('name: API_TOKEN with its value after the pair REGION', 'env:', '  - name: REGION', '    value: eu', '  - name: API_TOKEN', '    value: HEX'),
  env('API_TOKEN on the line after REGION', 'REGION=eu', 'API_TOKEN=HEX'),
  env('authtoken on the line after REGION', 'REGION=eu', 'authtoken=HEX'),
  env('TOKENIZER_SECRET on the line after REGION', 'REGION=eu', 'TOKENIZER_SECRET=HEX'),
];

const BETWEEN: Record<string, Case[]> = {
  'a fallback with the "or" operator': [
    py('api_token = a setting or the value', 'api_token = os.environ.get("SVC") or "HEX"'),
    ts('apiToken = a setting || the value', "export const apiToken = process.env.SVC || 'HEX';"),
    ts('the property apiToken: a setting || the value', "export const config = { apiToken: process.env.SVC || 'HEX' };"),
    ts('apiToken ||= the value', 'let apiToken = process.env.SVC;', "apiToken ||= 'HEX';"),
  ],
  'a null fallback': [
    ts('apiToken = a setting ?? the value', "export const apiToken = process.env.SVC ?? 'HEX';"),
    ts('apiToken ??= the value', 'let apiToken: string | undefined;', "apiToken ??= 'HEX';"),
    ts('the property apiToken: a setting ?? the value', "export const config = { apiToken: process.env.SVC ?? 'HEX' };"),
    yaml('the key api_token with a default in ${:-}', 'api_token: ${SVC:-HEX}'),
    env('API_TOKEN with a default in ${:-}', 'API_TOKEN=${SVC:-HEX}'),
  ],
  'an arrow': [
    ts('apiToken = () => the value', "export const apiToken = () => 'HEX';"),
    ts('the property apiToken: () => the value', "export const config = { apiToken: () => 'HEX' };"),
    ts('apiToken = (): string => the value', "export const apiToken = (): string => 'HEX';"),
    py('api_token = lambda: the value', 'api_token = lambda: "HEX"'),
    py('def api_token() -> str: return the value', 'def api_token() -> str: return "HEX"'),
    go('apiToken <- the value', 'func send(apiToken chan string) {', '\tapiToken <- "HEX"', '}'),
  ],
  'a sum': [
    py('api_token = a prefix + the value', 'api_token = "v1" + "HEX"'),
    ts('apiToken = a prefix + the value', "export const apiToken = 'v1' + 'HEX';"),
    go('apiToken = a prefix + the value', 'var apiToken = "v1" + "HEX"'),
  ],
  'a conditional': [
    py('api_token = None if live else the value', 'api_token = None if live else "HEX"'),
    py('api_token = the value if dev else None', 'api_token = "HEX" if dev else None'),
    ts('apiToken = live ? empty : the value', "export const apiToken = live ? '' : 'HEX';"),
    ts('apiToken = dev ? the value : empty', "export const apiToken = dev ? 'HEX' : '';"),
  ],
  'a call that takes the value': [
    py('api_token = str(the value)', 'api_token = str("HEX")'),
    py('api_token = bytes.fromhex(the value)', 'api_token = bytes.fromhex("HEX")'),
    py('api_token = os.environ.get(a name, the value)', 'api_token = os.environ.get("SVC", "HEX")'),
    ts('apiToken = String(the value)', "export const apiToken = String('HEX');"),
    ts("apiToken = Buffer.from(the value, 'hex')", "export const apiToken = Buffer.from('HEX', 'hex');"),
    go('apiToken = strings.TrimSpace(the value)', 'var apiToken = strings.TrimSpace("HEX")'),
    go('apiToken = cmp.Or of a setting and the value', 'var apiToken = cmp.Or(os.Getenv("SVC"), "HEX")'),
  ],
  'a type after the name': [
    py('api_token: str', 'api_token: str = "HEX"'),
    py('api_token: Optional[str]', 'api_token: Optional[str] = "HEX"'),
    ts('apiToken: string', "export const apiToken: string = 'HEX';"),
    ts('apiToken: string | undefined', "export const apiToken: string | undefined = 'HEX';"),
    ts('apiToken: Readonly<string>', "export const apiToken: Readonly<string> = 'HEX';"),
    go('var apiToken string', 'var apiToken string = "HEX"'),
  ],
  'a cast': [
    py('api_token = cast(str, the value)', 'api_token = cast(str, "HEX")'),
    ts('apiToken = <string>the value', "export const apiToken = <string>'HEX';"),
    ts('apiToken = (the value as string)', "export const apiToken = ('HEX' as string);"),
    go('apiToken = []byte(the value)', 'var apiToken = []byte("HEX")'),
    go('apiToken = string(the value)', 'var apiToken = string("HEX")'),
    yaml('the key api_token with !!str', 'api_token: !!str HEX'),
  ],
  'brackets around the value': [
    py('api_token = (the value)', 'api_token = ("HEX")'),
    py('api_tokens = [the value]', 'api_tokens = ["HEX"]'),
    py('api_tokens = {the value}', 'api_tokens = {"HEX"}'),
    ts('apiToken = (the value)', "export const apiToken = ('HEX');"),
    ts('apiTokens = [the value]', "export const apiTokens = ['HEX'];"),
    go('apiToken = (the value)', 'var apiToken = ("HEX")'),
    go('apiTokens = []string{the value}', 'var apiTokens = []string{"HEX"}'),
    json('the key apiTokens with [the value]', '{"apiTokens": ["HEX"]}'),
    yaml('the key api_tokens with [the value]', 'api_tokens: [HEX]'),
  ],
  'the value on the line below its name': [
    py('api_token = a backslash, then the value', 'api_token = \\', '    "HEX"'),
    py('api_token = an open bracket, then the value', 'api_token = (', '    "HEX"', ')'),
    ts('apiToken =, then the value', 'export const apiToken =', "  'HEX';"),
    go('apiToken =, then the value', 'var apiToken =', '\t"HEX"'),
    json('the key apiToken, then the value', '{', '  "apiToken":', '    "HEX"', '}'),
    yaml('the key api_token, then the value', 'api_token:', '  HEX'),
    yaml('the key api_token with >-, then the value', 'api_token: >-', '  HEX'),
    yaml('the key api_token with |, then the value', 'api_token: |', '  HEX'),
  ],
};

const CELLS_WITH_A_HEADER: Case[] = [
  md('api_token beside the value', '| Name | Value |', '| --- | --- |', '| api_token | HEX |'),
  md('`API_TOKEN` beside the value in code marks', '| Name | Value |', '| --- | --- |', '| `API_TOKEN` | `HEX` |'),
  md('client_secret beside the value under Setting', '| Setting | Value |', '| --- | --- |', '| client_secret | HEX |'),
  md('api_token with a cell between it and the value', '| Name | Region | Value |', '| --- | --- | --- |', '| api_token | eu | HEX |'),
  md('api_token beside the value in the second row', '| Name | Value |', '| --- | --- |', '| region | eu |', '| api_token | HEX |'),
  md('api_token beside the value with no outer bars', 'Name | Value', '--- | ---', 'api_token | HEX'),
  ts('api_token beside the value in a list of rows', "export const rows = [", "  ['name', 'value'],", "  ['api_token', 'HEX'],", '];'),
  py('api_token beside the value in a list of rows', 'rows = [', '    ("name", "value"),', '    ("api_token", "HEX"),', ']'),
];

const CELLS_WITHOUT_A_HEADER: Case[] = [
  md('api_token beside the value', '| api_token | HEX |'),
  md('`API_TOKEN` beside the value in code marks', '| `API_TOKEN` | `HEX` |'),
  md('client_secret beside the value', '| client_secret | HEX |'),
  md('api_token with a cell between it and the value', '| api_token | eu | HEX |'),
  md('api_token beside the value in the second row', '| region | eu |', '| api_token | HEX |'),
  md('api_token beside the value with no outer bars', 'api_token | HEX'),
  ts('api_token beside the value in a list of rows', "export const rows = [", "  ['api_token', 'HEX'],", '];'),
  py('api_token beside the value in a list of rows', 'rows = [', '    ("api_token", "HEX"),', ']'),
];

const ONE_LEVEL_DOWN: Case[] = [
  json('the key prod in the map secrets', '{', '  "secrets": {', '    "prod": "HEX"', '  }', '}'),
  json('the key prod in the map secrets, on one line', '{"secrets":{"prod":"HEX"}}'),
  json('the key prod after another in the map secrets', '{', '  "secrets": {', '    "region": "eu",', '    "prod": "HEX"', '  }', '}'),
  json('an entry of the list tokens', '{', '  "tokens": [', '    "HEX"', '  ]', '}'),
  yaml('the key prod in the map secrets', 'secrets:', '  prod: HEX'),
  yaml('the key prod in the map secrets, on one line', 'secrets: { prod: HEX }'),
  yaml('the key prod after another in the map secrets', 'secrets:', '  region: eu', '  prod: HEX'),
  yaml('an entry of the list tokens', 'tokens:', '  - HEX'),
  ts('the key prod in the map secrets', 'export const secrets = {', "  prod: 'HEX',", '};'),
  ts('the key prod in the map secrets, on one line', "export const secrets = { prod: 'HEX' };"),
  ts('the key prod after another in the map secrets', 'export const secrets = {', "  region: 'eu',", "  prod: 'HEX',", '};'),
  ts('an entry of the list tokens', 'export const tokens = [', "  'HEX',", '];'),
];

const TWO_LEVELS_DOWN: Case[] = [
  json('the key eu in prod in the map secrets', '{', '  "secrets": {', '    "prod": {', '      "eu": "HEX"', '    }', '  }', '}'),
  json('the key eu in prod in the map secrets, on one line', '{"secrets":{"prod":{"eu":"HEX"}}}'),
  json('the key prod of an entry of the list tokens', '{', '  "tokens": [', '    {', '      "prod": "HEX"', '    }', '  ]', '}'),
  json('an entry of the list prod in the map secrets', '{', '  "secrets": {', '    "prod": [', '      "HEX"', '    ]', '  }', '}'),
  yaml('the key eu in prod in the map secrets', 'secrets:', '  prod:', '    eu: HEX'),
  yaml('the key eu in prod in the map secrets, on one line', 'secrets: { prod: { eu: HEX } }'),
  yaml('the key prod of an entry of the list tokens', 'tokens:', '  - prod: HEX'),
  yaml('an entry of the list prod in the map secrets', 'secrets:', '  prod:', '    - HEX'),
  ts('the key eu in prod in the map secrets', 'export const secrets = {', '  prod: {', "    eu: 'HEX',", '  },', '};'),
  ts('the key eu in prod in the map secrets, on one line', "export const secrets = { prod: { eu: 'HEX' } };"),
  ts('the key prod of an entry of the list tokens', 'export const tokens = [', '  {', "    prod: 'HEX',", '  },', '];'),
  ts('an entry of the list prod in the map secrets', 'export const secrets = {', '  prod: [', "    'HEX',", '  ],', '};'),
];

function hold(title: string, cases: Case[]): void {
  describe(title, () => {
    for (const [name, file, content] of cases) {
      for (const width of WIDTHS) {
        it(`${name}, ${width} characters: one HIGH on the value's line`, async () => {
          const value = hex(width, name);
          const text = content(value);
          expect(await rows(file, text)).toEqual([['high', file, lineOf(text, value)]]);
        }, 120_000);
      }
    }
  });
}

describe('AST-CRED-003 on a hex value that a credential word names (#1232, #1090)', () => {
  hold('the name is the identifier, the key or the name field', NAMED);
  hold('the same, on the line after an unrelated assignment', NAMED_BELOW_ANOTHER);
  for (const [between, cases] of Object.entries(BETWEEN)) hold(`between the name and the value: ${between}`, cases);
  hold('a row of cells below a header row', CELLS_WITH_A_HEADER);
  hold('a row of cells with no header row', CELLS_WITHOUT_A_HEADER);
  hold('the name is that of the map or list, one level up', ONE_LEVEL_DOWN);
  hold('the name is that of the map or list, two levels up', TWO_LEVELS_DOWN);
});
