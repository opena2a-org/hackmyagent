#!/usr/bin/env node

/**
 * generate-cbom.mjs: writes the inventory of every cryptographic use in this
 * repository, as a CycloneDX document with cryptographic properties
 * (cbom.cdx.json) and as a table for a reader (docs/cryptography-inventory.md).
 *
 * Usage: node scripts/generate-cbom.mjs            write both files
 *        node scripts/generate-cbom.mjs --check    write nothing; exit 1 when
 *                                                  a committed file differs
 *        node scripts/generate-cbom.mjs --json     print the uses, write nothing
 *        ... --root <dir>                          read and write under <dir>
 *
 * The form is the one of the inventory in opena2a-org/secretless-ai, so the
 * two can be read side by side. What is read here, with the TypeScript parser:
 *
 *   - every call into the platform crypto module (`crypto`, `node:crypto`, the
 *     global Web Crypto object), whether through a namespace import, a named
 *     import, `require`, a destructured binding, or an alias. An alias is a
 *     name whose initializer mentions a crypto function without calling it,
 *     as in `const scryptAsync = promisify(crypto.scrypt)`: each call of the
 *     alias is one use, at the line of the call. An exported alias is
 *     followed into the files that import it, and a function kept in a
 *     property is followed to every call of a property of that name in its
 *     file. A mention that is neither a call nor such a declaration is listed
 *     itself, so no function leaves through a value this program does not
 *     follow;
 *   - every call into a dependency that signs, verifies, hashes or makes a key
 *     for this code, from the tables below, and every call of a name imported
 *     from any other package whose purpose is cryptography, listed as not
 *     classified until a table names it;
 *   - every call that opens a connection (`fetch`, `http`, `https`, `http2`,
 *     `tls`, `net`), with the protocol options the call states;
 *   - in workflow files, shell scripts and Dockerfiles, the lines that run a
 *     digest or signing command, publish with provenance, or ask for a signed
 *     identity token. These files are read line by line, comments left out.
 *
 * Listed apart, one row for each file: test code and fixtures that call a
 * crypto function, vendored files that name an algorithm, and the texts and
 * patterns of the program that name an algorithm, a key format, or an API key
 * or token of another party. The last kind is a detection rule or a message
 * about somebody else's key, not a use.
 *
 * What a parser cannot see is what a result protects, how long that has to be
 * trusted, whether the data names the algorithm, and how the algorithm would
 * be replaced. Those facts are read from scripts/crypto-uses.json, keyed by
 * file, enclosing function and function called, never by line; where two such
 * calls of one function keep their results in different places, `#1` and `#2`
 * after the key name each by its order in the source. A use with no record
 * there is listed with "not recorded", and a record that matches no use stops
 * this program.
 *
 * The version of a library is the one package-lock.json resolves. What a
 * library offers beyond the classical algorithms is read from the files of that
 * version under node_modules; when those are absent or of another version, and
 * for Node.js itself, which no lockfile holds, the field says "not verified".
 *
 * The same source gives the same bytes: no timestamp, no serial number, no
 * network, uses in the order of file, line and column.
 *
 * __tests__/repo/crypto-inventory.test.ts runs `--check`, so a crypto call that
 * is added, removed or moved without a regeneration fails `npm test`.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Where the files are committed, relative to the root of the repository. */
export const CBOM_PATH = 'cbom.cdx.json';
export const TABLE_PATH = 'docs/cryptography-inventory.md';
export const USES_PATH = 'scripts/crypto-uses.json';

/** The command that writes both files again, printed when `--check` fails. */
export const REGENERATE_COMMAND = 'node scripts/generate-cbom.mjs';

/**
 * The CycloneDX version that introduced `cryptoProperties`. The fields used
 * are `cryptoProperties.assetType`, `algorithmProperties` (primitive,
 * parameterSetIdentifier, curve, mode, cryptoFunctions, executionEnvironment,
 * implementationPlatform) and `evidence.occurrences` (location, line, offset,
 * symbol, additionalContext). What the specification has no field for is a
 * `hackmyagent:` property of the component. A connection is a component of
 * assetType `protocol`. A file listed apart is a component of type `file`, so a
 * count of the `cryptographic-asset` components is the count of the uses.
 */
const SPEC_VERSION = '1.6';

const NOT_RECORDED = 'not recorded';
const NOT_CLASSIFIED = 'not classified';
const NOT_VERIFIED = 'not verified';
const NO_CRYPTOGRAPHY = 'no cryptography';

/** Directories that hold no source of this repository: installed, built or fetched. */
const SKIPPED_DIRS = new Set(['node_modules', 'dist', 'models', 'coverage']);

/** Top-level directories that hold tests, what tests read, or a server for tests. */
const TEST_ROOTS = new Set(['__tests__', 'test', 'test-fixtures', 'test-server', 'golden', 'benchmarks']);

const CODE_FILE = /\.(ts|mts|cts|js|mjs|cjs)$/;
const SCRIPT_FILE = /(\.sh|(^|\/)Dockerfile[^/]*)$/;

/** Where a file is listed: with the uses, or apart as test code or vendored. */
function roleOf(file) {
  const parts = file.split('/');
  if (parts.includes('vendor')) return 'vendored';
  if (TEST_ROOTS.has(parts[0]) || parts.includes('fixtures') || parts.includes('__snapshots__')) return 'test';
  if (/\.test\.[cm]?[jt]s$/.test(file) || /^vitest\.[^/]*$/.test(file)) return 'test';
  return 'program';
}

/** Every regular file of the tree by kind, in code point order. */
function listFiles(root) {
  const code = [];
  const text = [];
  const vendored = [];
  const walk = (rel) => {
    for (const entry of fs.readdirSync(path.join(root, rel), { withFileTypes: true })) {
      const child = rel === '' ? entry.name : `${rel}/${entry.name}`;
      if (entry.isDirectory()) {
        if (!SKIPPED_DIRS.has(entry.name) && (rel !== '' || !entry.name.startsWith('.'))) walk(child);
      } else if (entry.isFile()) {
        if (roleOf(child) === 'vendored') vendored.push(child);
        else if (/\.d\.ts$/.test(child)) continue;
        else if (CODE_FILE.test(child)) code.push(child);
        else if (SCRIPT_FILE.test(child) && roleOf(child) === 'program') text.push(child);
      }
    }
  };
  walk('');
  const workflows = path.join(root, '.github', 'workflows');
  if (fs.existsSync(workflows)) {
    for (const name of fs.readdirSync(workflows)) if (/\.ya?ml$/.test(name)) text.push(`.github/workflows/${name}`);
  }
  return { code: code.sort(), text: text.sort(), vendored: vendored.sort() };
}

// ---------------------------------------------------------------------------
// The platform crypto module
// ---------------------------------------------------------------------------

/** A table's own entry for a key, so `constructor` and `toString` find nothing. */
const own = (table, key) => (Object.hasOwn(table, key) ? table[key] : undefined);

const NODE_CRYPTO = 'node:crypto';
const PLATFORM_MODULES = new Set(['crypto', NODE_CRYPTO]);

/** Members of the module that are not functions doing cryptography. */
const NOT_A_USE = new Set([
  'constants', 'webcrypto', 'subtle', 'getHashes', 'getCiphers', 'getCurves', 'getFips', 'setFips',
  'getCipherInfo', 'setEngine', 'secureHeapUsed',
]);

/** operation, CycloneDX primitive, CycloneDX cryptoFunctions, for each function. */
const PLATFORM = {
  createHash: ['hash', 'hash', ['digest']],
  hash: ['hash', 'hash', ['digest']],
  createHmac: ['mac', 'mac', ['tag']],
  createCipheriv: ['encrypt', 'block-cipher', ['encrypt']],
  createDecipheriv: ['decrypt', 'block-cipher', ['decrypt']],
  createSign: ['sign', 'signature', ['sign']],
  createVerify: ['verify', 'signature', ['verify']],
  sign: ['sign', 'signature', ['sign']],
  verify: ['verify', 'signature', ['verify']],
  scrypt: ['derive key', 'kdf', ['keyderive']],
  scryptSync: ['derive key', 'kdf', ['keyderive']],
  pbkdf2: ['derive key', 'kdf', ['keyderive']],
  pbkdf2Sync: ['derive key', 'kdf', ['keyderive']],
  hkdf: ['derive key', 'kdf', ['keyderive']],
  hkdfSync: ['derive key', 'kdf', ['keyderive']],
  argon2: ['derive key', 'kdf', ['keyderive']],
  argon2Sync: ['derive key', 'kdf', ['keyderive']],
  generateKeyPair: ['generate key', 'other', ['keygen']],
  generateKeyPairSync: ['generate key', 'other', ['keygen']],
  generateKey: ['generate key', 'other', ['keygen']],
  generateKeySync: ['generate key', 'other', ['keygen']],
  randomBytes: ['random', 'drbg', ['generate']],
  randomFill: ['random', 'drbg', ['generate']],
  randomFillSync: ['random', 'drbg', ['generate']],
  randomInt: ['random', 'drbg', ['generate']],
  randomUUID: ['random', 'drbg', ['generate']],
  getRandomValues: ['random', 'drbg', ['generate']],
  createPublicKey: ['read key', 'other', ['other']],
  createPrivateKey: ['read key', 'other', ['other']],
  createSecretKey: ['read key', 'other', ['other']],
  timingSafeEqual: ['compare', 'other', ['other']],
  publicEncrypt: ['encrypt', 'pke', ['encrypt']],
  privateDecrypt: ['decrypt', 'pke', ['decrypt']],
  privateEncrypt: ['sign', 'pke', ['sign']],
  publicDecrypt: ['verify', 'pke', ['verify']],
  diffieHellman: ['agree key', 'key-agree', ['other']],
  createECDH: ['agree key', 'key-agree', ['other']],
  createDiffieHellman: ['agree key', 'key-agree', ['other']],
  createDiffieHellmanGroup: ['agree key', 'key-agree', ['other']],
  getDiffieHellman: ['agree key', 'key-agree', ['other']],
  encapsulate: ['encapsulate key', 'kem', ['encapsulate']],
  decapsulate: ['decapsulate key', 'kem', ['decapsulate']],
  'subtle.digest': ['hash', 'hash', ['digest']],
  'subtle.sign': ['sign', 'signature', ['sign']],
  'subtle.verify': ['verify', 'signature', ['verify']],
  'subtle.encrypt': ['encrypt', 'other', ['encrypt']],
  'subtle.decrypt': ['decrypt', 'other', ['decrypt']],
  'subtle.deriveKey': ['derive key', 'kdf', ['keyderive']],
  'subtle.deriveBits': ['derive key', 'kdf', ['keyderive']],
  'subtle.generateKey': ['generate key', 'other', ['keygen']],
  'subtle.importKey': ['read key', 'other', ['other']],
  'subtle.exportKey': ['write key', 'other', ['other']],
  'subtle.wrapKey': ['encrypt', 'other', ['encrypt']],
  'subtle.unwrapKey': ['decrypt', 'other', ['decrypt']],
};

// ---------------------------------------------------------------------------
// Crypto dependencies: the calls this code makes, and what each one does.
// ---------------------------------------------------------------------------

const NOBLE_PQ = '@noble/post-quantum';
const NOBLE_METHODS = {
  keygen: ['generate key', ['keygen']],
  sign: ['sign', ['sign']],
  verify: ['verify', ['verify']],
  encapsulate: ['encapsulate key', ['encapsulate']],
  decapsulate: ['decapsulate key', ['decapsulate']],
  getPublicKey: ['read key', ['other']],
};
const NOBLE_ALGORITHM = /\b(ml_dsa|ml_kem|slh_dsa)_?([0-9a-z_]+)\b/;

/**
 * Packages whose whole purpose is cryptography. A call of anything imported
 * from one is a use, listed as not classified until a table above names it.
 */
const CRYPTO_PACKAGE =
  /^(@noble\/|@scure\/|@stablelib\/|@peculiar\/|tweetnacl|libsodium|sodium-native|sodium-plus|node-forge|jose$|jose\/|jsonwebtoken|jws$|bcrypt|argon2|crypto-js|elliptic|openpgp|hash-wasm|js-sha|sha\.js|md5$|scrypt-js|pbkdf2$|hkdf$|secp256k1|ed25519|mlkem|pqc|hash\.js|bn\.js$)/;

/**
 * The first-party packages that do cryptography for this code: what each
 * function does, read from the files of the version the lockfile resolves, and
 * the package that provides the algorithm (`by`). A row with `receiver` is a
 * method, matched by the text it is called on; a row without is a function,
 * matched by the name it is imported under.
 */
const ED25519 = { algorithm: 'Ed25519', primitive: 'signature', parameters: { curve: 'Ed25519' } };
const AIM_CORE = '@opena2a/aim-core';
const REGISTRY_CLIENT = '@opena2a/registry-client';
const CONTRIBUTE = '@opena2a/contribute';
const TELEMETRY = '@opena2a/telemetry';
const ARP = '@opena2a/aim-sdk';
const CONTRIBUTOR_TOKEN = { operation: 'hash', algorithm: 'SHA-256', primitive: 'hash', functions: ['digest'], parameters: { digestBits: 256, saltBytes: 32 }, by: 'node:crypto' };
const DEPENDENCY_CALLS = {
  [AIM_CORE]: {
    'AIMCore.sign': { ...ED25519, operation: 'sign', functions: ['sign'], receiver: /aim/i, by: 'tweetnacl' },
    'AIMCore.verify': { ...ED25519, operation: 'verify', functions: ['verify'], receiver: /aim/i, by: 'tweetnacl' },
    'AIMCore.getIdentity': { ...ED25519, operation: 'generate key', functions: ['keygen'], receiver: /aim/i, by: 'tweetnacl', note: 'made when the store holds none' },
    sign: { ...ED25519, operation: 'sign', functions: ['sign'], by: 'tweetnacl' },
    verify: { ...ED25519, operation: 'verify', functions: ['verify'], by: 'tweetnacl' },
    createIdentity: { ...ED25519, operation: 'generate key', functions: ['keygen'], by: 'tweetnacl' },
    getOrCreateIdentity: { ...ED25519, operation: 'generate key', functions: ['keygen'], by: 'tweetnacl' },
    loadIdentity: { ...ED25519, operation: 'read key', functions: ['other'], by: 'tweetnacl' },
  },
  [REGISTRY_CLIENT]: {
    'FirstPartySigner.sign': { ...ED25519, operation: 'sign', functions: ['sign'], receiver: /signer$/i, by: 'tweetnacl' },
    FirstPartySigner: { ...ED25519, operation: 'read key', functions: ['other'], by: 'tweetnacl' },
    firstPartySignerFromEnv: { ...ED25519, operation: 'read key', functions: ['other'], by: 'tweetnacl' },
    decodeSecretKey: { ...ED25519, operation: 'read key', functions: ['other'], by: 'tweetnacl' },
  },
  [CONTRIBUTE]: {
    getContributorToken: CONTRIBUTOR_TOKEN,
    generateContributorToken: CONTRIBUTOR_TOKEN,
  },
  [TELEMETRY]: {
    'telemetry.init': { operation: 'hash', algorithm: 'SHA-256', primitive: 'hash', functions: ['digest'], parameters: { digestBits: 256 }, receiver: /^tele$/, by: 'node:crypto' },
  },
  [ARP]: {
    'export *': {
      operation: 'verify', algorithm: 'Ed25519 with ML-DSA', primitive: 'signature', functions: ['verify'],
      parameters: { parameterSet: 'ML-DSA-44, ML-DSA-65 or ML-DSA-87' }, by: '@noble/ed25519, @noble/post-quantum',
      kind: 'hybrid', family: 'hybrid',
    },
  },
};

/** Packages of the tables whose every other exported signing or key function is listed as not classified. */
const FIRST_PARTY_CRYPTO_NAME = /sign|verif|encrypt|decrypt|keypair|identity|mldsa|hybrid|hash/i;

const dependencyOf = (spec) => Object.keys(DEPENDENCY_CALLS).find((name) => spec === name || spec.startsWith(`${name}/`));

// ---------------------------------------------------------------------------
// Connections
// ---------------------------------------------------------------------------

const NETWORK_MODULE = /^(?:node:)?(https?|http2|tls|net)$/;
const NETWORK_METHODS = {
  http: new Set(['request', 'get', 'createServer', 'Agent', 'Server']),
  https: new Set(['request', 'get', 'createServer', 'Agent', 'Server']),
  http2: new Set(['connect', 'createServer', 'createSecureServer']),
  tls: new Set(['connect', 'createServer', 'createSecureContext', 'TLSSocket']),
  net: new Set(['connect', 'createConnection', 'createServer']),
};
/** The options that choose a protocol version, a suite, a curve or the check of the other side. */
const TLS_OPTIONS = ['minVersion', 'maxVersion', 'secureProtocol', 'ciphers', 'ecdhCurve', 'sigalgs', 'rejectUnauthorized', 'checkServerIdentity'];
const TLS_OPTION_LINES = new Set(['minVersion', 'maxVersion', 'secureProtocol', 'ciphers', 'ecdhCurve', 'sigalgs']);
const TLS = 'TLS';
const TLS_BY_ADDRESS = 'TLS for an https address, none for an http one';

// ---------------------------------------------------------------------------
// Texts and patterns that name an algorithm or a key format
// ---------------------------------------------------------------------------

const NAMED_IN_TEXT = [
  ['private key block', /PRIVATE KEY/], ['certificate block', /BEGIN CERTIFICATE/], ['PGP', /\bPGP\b/],
  ['MD5', /\bmd5/i], ['SHA-1', /\bsha-?1\b/i], ['SHA-256', /sha-?256/i], ['SHA-512', /sha-?512/i], ['HMAC', /\bhmac/i],
  ['AES', /\baes\b/i], ['RSA', /\brsa\b/i], ['ECDSA', /\becdsa\b/i], ['Ed25519', /ed25519/i], ['X25519', /x25519/i],
  ['ML-DSA', /\bml-?_?dsa/i], ['ML-KEM', /\bml-?_?kem/i], ['bcrypt', /bcrypt/i], ['scrypt', /\bscrypt/i], ['Argon2', /argon2/i],
  ['PBKDF2', /pbkdf2/i], ['JWT', /\bjwt\b/i], ['TLS', /\b(?:m?tls|ssl)\b/i],
];

/**
 * The keys and tokens of other parties that the rules of the program look for
 * are not written here: they are read from the registry of credential shapes,
 * the one place of the source that names them, so a shape added there is read
 * here in the same change. Each shape has a label and its `guards`, the pieces
 * of text that mark a rule or a text written for that shape.
 */
const SHAPE_REGISTRY = 'src/types/credential-format.ts';
const SHAPE_LIST = 'CREDENTIAL_SHAPES';

/** A token of another party that no shape of the registry stands for, and a secret a pattern names by a word. */
const IN_PATTERNS_ONLY = 'pattern';
const SECRET_IN_TEXT = [
  ['bearer token', /\bbearer\b/i],
  ['password, secret, token or key named by word', /pass(?:word|wd|phrase)|secret|token|credential|(?:api|private|access)[^a-z]{0,8}key/i, IN_PATTERNS_ONLY],
];

/** [label, guards] of each shape of the registry under `root`, in its order; none where the tree has no registry. */
function shapesOfRegistry(root) {
  const file = path.join(root, SHAPE_REGISTRY);
  if (!fs.existsSync(file)) return [];
  const source = ts.createSourceFile(SHAPE_REGISTRY, fs.readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const shapes = [];
  const visit = (node) => {
    const list = ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.name.text === SHAPE_LIST ? unwrap(node.initializer) : undefined;
    if (list && ts.isArrayLiteralExpression(list)) {
      for (const element of list.elements) {
        if (!ts.isObjectLiteralExpression(element)) continue;
        const member = (name) => unwrap(element.properties.find((p) => ts.isPropertyAssignment(p) && p.name.getText(source) === name)?.initializer);
        const label = member('label');
        const guards = member('guards');
        if (!label || !ts.isStringLiteralLike(label) || !guards || !ts.isArrayLiteralExpression(guards)) continue;
        shapes.push([label.text, guards.elements.filter((guard) => ts.isStringLiteralLike(guard)).map((guard) => guard.text)]);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return shapes;
}

/** Whether a text holds a guard where no letter or digit stands before it, so a longer word that ends the same is not read as one. */
function holdsGuard(text, guard) {
  for (let at = text.indexOf(guard); at >= 0; at = text.indexOf(guard, at + 1)) {
    if (at === 0 || !/[A-Za-z0-9]/.test(guard[0]) || !/[A-Za-z0-9]/.test(text[at - 1])) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Reading one file
// ---------------------------------------------------------------------------

function unwrap(node) {
  let current = node;
  while (
    current &&
    (ts.isParenthesizedExpression(current) ||
      ts.isAsExpression(current) ||
      ts.isNonNullExpression(current) ||
      ts.isTypeAssertionExpression(current) ||
      (ts.isSatisfiesExpression && ts.isSatisfiesExpression(current)) ||
      ts.isAwaitExpression(current))
  ) {
    current = current.expression;
  }
  return current;
}

function isFunctionLike(node) {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isConstructorDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node)
  );
}

/** The module a `require('x')` or `import('x')` expression loads, or null. */
function loadedModule(node) {
  const expr = unwrap(node);
  if (!expr || !ts.isCallExpression(expr) || expr.arguments.length < 1) return null;
  const isRequire = ts.isIdentifier(expr.expression) && expr.expression.text === 'require';
  const isImport = expr.expression.kind === ts.SyntaxKind.ImportKeyword;
  const arg = expr.arguments[0];
  if ((isRequire || isImport) && ts.isStringLiteralLike(arg)) return arg.text;
  return null;
}

function memberName(node) {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) {
    return node.argumentExpression.text;
  }
  return null;
}

class FileScan {
  constructor(file, text) {
    this.file = file;
    const kind = /\.[cm]?js$/.test(file) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
    this.source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
    this.text = text;
    /** identifiers bound to the platform crypto module */
    this.namespaces = new Set();
    /** identifiers bound to its `subtle` object */
    this.subtles = new Set();
    /** identifier -> { fn, via } for a crypto function reachable by a bare name */
    this.functions = new Map();
    /** property name -> { fn, via } for a crypto function kept in a property */
    this.properties = new Map();
    /** the declarations that only give a crypto function another name */
    this.aliasNodes = new Set();
    /** identifier -> repository path, for `import * as x from './local'` */
    this.localNamespaces = new Map();
    /** [local name, imported name, specifier] of named imports of local modules */
    this.localImports = [];
    /** exported name -> local name */
    this.exported = new Map();
    /** identifier -> package, for a name imported from a crypto package */
    this.packageBindings = new Map();
    /** identifier -> { dependency, name } for a name imported from a package of DEPENDENCY_CALLS */
    this.dependencyBindings = new Map();
    /** identifier -> the network modules it can stand for */
    this.networkModules = new Map();
    /** identifier -> { modules, method } for a function imported from a network module */
    this.networkFunctions = new Map();
    this.modules = new Set();
    this.importsPlatform = false;
    this.collectStatic();
  }

  collectStatic() {
    const visit = (node) => {
      if (ts.isImportDeclaration(node) && ts.isStringLiteralLike(node.moduleSpecifier)) {
        const spec = node.moduleSpecifier.text;
        this.modules.add(spec);
        const clause = node.importClause;
        const platform = PLATFORM_MODULES.has(spec);
        if (platform) this.importsPlatform = true;
        if (clause && !clause.isTypeOnly && CRYPTO_PACKAGE.test(spec)) {
          if (clause.name) this.packageBindings.set(clause.name.text, spec);
          const bindings = clause.namedBindings;
          if (bindings && ts.isNamespaceImport(bindings)) this.packageBindings.set(bindings.name.text, spec);
          else if (bindings) for (const element of bindings.elements) this.packageBindings.set(element.name.text, spec);
        }
        if (clause && !clause.isTypeOnly) this.bindOther(spec, clause);
        if (clause && !clause.isTypeOnly) {
          if (clause.name && platform) this.namespaces.add(clause.name.text);
          const bindings = clause.namedBindings;
          if (bindings && ts.isNamespaceImport(bindings)) {
            if (platform) this.namespaces.add(bindings.name.text);
            else if (spec.startsWith('.')) this.localNamespaces.set(bindings.name.text, spec);
          } else if (bindings && ts.isNamedImports(bindings)) {
            for (const element of bindings.elements) {
              const imported = (element.propertyName ?? element.name).text;
              if (platform) this.bindMember(element.name.text, imported);
              else if (spec.startsWith('.')) this.localImports.push([element.name.text, imported, spec]);
            }
          }
        }
      } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument) && ts.isStringLiteralLike(node.argument.literal)) {
        this.modules.add(node.argument.literal.text);
      } else if (ts.isCallExpression(node)) {
        const spec = loadedModule(node);
        if (spec) this.modules.add(spec);
      } else if (
        ts.isExportDeclaration(node) && node.exportClause && ts.isNamedExports(node.exportClause) &&
        node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier) && PLATFORM_MODULES.has(node.moduleSpecifier.text)
      ) {
        // `export { scrypt as kdf } from 'crypto'`: the name is followed into its importers.
        for (const element of node.exportClause.elements) {
          const local = `export:${element.name.text}`;
          if (this.bindMember(local, (element.propertyName ?? element.name).text)) this.exported.set(element.name.text, local);
        }
      } else if (ts.isExportDeclaration(node) && node.exportClause && ts.isNamedExports(node.exportClause) && !node.moduleSpecifier) {
        for (const element of node.exportClause.elements) {
          this.exported.set(element.name.text, (element.propertyName ?? element.name).text);
        }
      } else if (ts.isVariableStatement(node) && node.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) {
        for (const declaration of node.declarationList.declarations) {
          if (ts.isIdentifier(declaration.name)) this.exported.set(declaration.name.text, declaration.name.text);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    // The global Web Crypto object, where no import gives `crypto` another meaning.
    if (!this.namespaces.has('crypto') && !this.functions.has('crypto')) this.globalCrypto = true;
  }

  /** The names an import gives to a network module or to a function of a first-party package. */
  bindOther(spec, clause) {
    const network = NETWORK_MODULE.exec(spec)?.[1];
    const dependency = dependencyOf(spec);
    if (!network && !dependency) return;
    const bindings = clause.namedBindings;
    const whole = [clause.name, bindings && ts.isNamespaceImport(bindings) ? bindings.name : undefined].filter(Boolean);
    if (network) for (const name of whole) this.networkModules.set(name.text, [network]);
    if (!bindings || !ts.isNamedImports(bindings)) return;
    for (const element of bindings.elements) {
      if (element.isTypeOnly) continue;
      this.bindOtherMember(spec, element.name.text, (element.propertyName ?? element.name).text);
    }
  }

  bindOtherMember(spec, local, imported) {
    const network = NETWORK_MODULE.exec(spec)?.[1];
    const dependency = dependencyOf(spec);
    if (network && NETWORK_METHODS[network].has(imported)) this.networkFunctions.set(local, { modules: [network], method: imported });
    if (dependency && (own(DEPENDENCY_CALLS[dependency], imported) || (FIRST_PARTY_CRYPTO_NAME.test(imported) && !/error$/i.test(imported)))) {
      this.dependencyBindings.set(local, { dependency, name: imported });
    }
  }

  /** The network modules an expression can stand for: `https`, `secure ? https : http`. */
  networkOf(node) {
    const expr = unwrap(node);
    if (!expr) return [];
    if (ts.isIdentifier(expr)) return this.networkModules.get(expr.text) ?? [];
    if (ts.isConditionalExpression(expr)) return [...new Set([...this.networkOf(expr.whenTrue), ...this.networkOf(expr.whenFalse)])].sort();
    const network = NETWORK_MODULE.exec(loadedModule(expr) ?? '')?.[1];
    return network ? [network] : [];
  }

  /** What a call that opens a connection states, or null for any other call. */
  connection(node) {
    const callee = unwrap(node.expression);
    if (!callee) return null;
    if (this.isGlobalFetch(callee)) return this.describeConnection(['http', 'https'], 'fetch', node.arguments ?? [], 'fetch');
    if (ts.isIdentifier(callee) && this.networkFunctions.has(callee.text)) {
      const { modules, method } = this.networkFunctions.get(callee.text);
      return this.describeConnection(modules, method, node.arguments ?? [], `${modules.join(' or ')}.${method}`);
    }
    const member = memberName(callee);
    if (member === null) return null;
    const modules = this.networkOf(callee.expression).filter((name) => NETWORK_METHODS[name].has(member));
    if (modules.length === 0) return null;
    return this.describeConnection(modules, member, node.arguments ?? [], `${modules.join(' or ')}.${member}`);
  }

  /** The platform's `fetch`: the bare name where the file declares no other, or a member of the global object. */
  isGlobalFetch(node) {
    if (ts.isPropertyAccessExpression(node)) {
      return node.name.text === 'fetch' && ts.isIdentifier(node.expression) && ['globalThis', 'global'].includes(node.expression.text);
    }
    return ts.isIdentifier(node) && node.text === 'fetch' && !this.declares('fetch');
  }

  declares(name) {
    this.declared ??= new Map();
    if (this.declared.has(name)) return this.declared.get(name);
    let declared = false;
    const visit = (node) => {
      if (declared) return;
      if ((ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isFunctionDeclaration(node) || ts.isImportSpecifier(node) || ts.isBindingElement(node)) &&
        node.name && ts.isIdentifier(node.name) && node.name.text === name) declared = true;
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    this.declared.set(name, declared);
    return declared;
  }

  describeConnection(modules, method, args, api) {
    const address = this.addressOf(args[0]);
    let algorithm;
    if (modules.length === 1 && (modules[0] === 'https' || modules[0] === 'tls' || method === 'createSecureServer')) algorithm = TLS;
    else if (modules.length === 1 && modules[0] === 'http') algorithm = 'none (plain HTTP)';
    else if (modules.length === 1 && modules[0] === 'net') algorithm = 'none (plain socket)';
    else if (/^https:/i.test(address)) algorithm = TLS;
    else if (/^http:/i.test(address)) algorithm = 'none (plain HTTP)';
    else algorithm = TLS_BY_ADDRESS;
    const parameters = {};
    for (const arg of args) {
      const expr = unwrap(arg);
      if (expr && ts.isObjectLiteralExpression(expr)) Object.assign(parameters, this.optionsOf(expr, TLS_OPTIONS));
    }
    if (algorithm.startsWith(TLS) && !TLS_OPTIONS.some((name) => name in parameters && name !== 'rejectUnauthorized')) {
      parameters.versionAndSuites = "the platform's defaults";
    }
    return { api, algorithm, parameters };
  }

  /** The start of an address, as far as the code states it. */
  addressOf(node) {
    const expr = node ? unwrap(node) : undefined;
    if (!expr) return '';
    if (ts.isTemplateExpression(expr)) {
      if (expr.head.text !== '') return expr.head.text;
      const first = this.valueOf(expr.templateSpans[0].expression);
      return first.known ? String(first.value) : '';
    }
    const value = this.valueOf(expr);
    if (value.known) return String(value.value);
    const local = ts.isIdentifier(expr) ? this.localConstant(expr) : undefined;
    return local ? this.addressOf(local) : '';
  }

  /** The initializer of the nearest `const` of that name around a node. */
  localConstant(node) {
    for (let current = node.parent; current; current = current.parent) {
      if (!ts.isBlock(current)) continue;
      for (const statement of current.statements) {
        if (!ts.isVariableStatement(statement) || !(statement.declarationList.flags & ts.NodeFlags.Const)) continue;
        for (const declaration of statement.declarationList.declarations) {
          if (ts.isIdentifier(declaration.name) && declaration.name.text === node.text && declaration.initializer !== node) return declaration.initializer;
        }
      }
    }
    return undefined;
  }

  /** `name` is the member `member` of the platform module. */
  bindMember(name, member) {
    if (member === 'webcrypto') return this.addTo(this.namespaces, name);
    if (member === 'subtle') return this.addTo(this.subtles, name);
    if (NOT_A_USE.has(member)) return false;
    if (this.functions.has(name)) return false;
    this.functions.set(name, { fn: member, via: null });
    return true;
  }

  addTo(set, name) {
    if (set.has(name)) return false;
    set.add(name);
    return true;
  }

  isNamespace(node) {
    const expr = unwrap(node);
    if (!expr) return false;
    if (ts.isIdentifier(expr)) {
      if (this.namespaces.has(expr.text)) return true;
      return expr.text === 'crypto' && this.globalCrypto === true && !this.declaresCrypto();
    }
    const spec = loadedModule(expr);
    if (spec && PLATFORM_MODULES.has(spec)) return true;
    const member = memberName(expr);
    if (member === 'webcrypto') return this.isNamespace(expr.expression);
    if (member === 'crypto') {
      const owner = unwrap(expr.expression);
      return ts.isIdentifier(owner) && ['globalThis', 'global', 'self', 'window'].includes(owner.text);
    }
    return false;
  }

  /** Whether the file itself declares a variable or parameter named `crypto`. */
  declaresCrypto() {
    if (this.cryptoDeclared === undefined) {
      let declared = false;
      const visit = (node) => {
        if (declared) return;
        if ((ts.isVariableDeclaration(node) || ts.isParameter(node)) && ts.isIdentifier(node.name) && node.name.text === 'crypto') {
          const init = node.initializer;
          if (!init || !this.isNamespaceInitializer(init)) declared = true;
        }
        ts.forEachChild(node, visit);
      };
      visit(this.source);
      this.cryptoDeclared = declared;
    }
    return this.cryptoDeclared;
  }

  isNamespaceInitializer(init) {
    const spec = loadedModule(init);
    return spec !== null && PLATFORM_MODULES.has(spec);
  }

  isSubtle(node) {
    const expr = unwrap(node);
    if (!expr) return false;
    if (ts.isIdentifier(expr)) return this.subtles.has(expr.text);
    return memberName(expr) === 'subtle' && this.isNamespace(expr.expression);
  }

  /**
   * The crypto function an expression names without calling it: `crypto.scrypt`,
   * `subtle.digest`, a bound name, or one of those with `.bind(...)`. Null for
   * any other expression.
   */
  functionNamed(node) {
    const expr = unwrap(node);
    if (!expr) return null;
    if (ts.isIdentifier(expr)) {
      const bound = this.functions.get(expr.text);
      if (!bound) return null;
      const how = bound.via && bound.via !== expr.text ? `${expr.text}, made with ${bound.via}` : expr.text;
      return { fn: bound.fn, via: expr.text === bound.fn && !bound.via ? null : how, alias: expr.text };
    }
    const member = memberName(expr);
    if (member !== null) {
      if (this.isNamespace(expr.expression)) return NOT_A_USE.has(member) ? null : { fn: member, via: null };
      if (this.isSubtle(expr.expression)) return { fn: `subtle.${member}`, via: null };
      const owner = unwrap(expr.expression);
      if (ts.isIdentifier(owner) && this.localNamespaces.has(owner.text)) {
        const target = this.resolveLocal?.(this.localNamespaces.get(owner.text));
        const local = target?.exported.get(member);
        const bound = local ? target.functions.get(local) : undefined;
        if (bound) return { fn: bound.fn, via: bound.via ?? member, alias: `${owner.text}.${member}` };
      }
    }
    return null;
  }

  /**
   * The crypto functions an expression mentions without calling them, not
   * looking inside function bodies: `promisify(crypto.scrypt)` mentions scrypt.
   */
  mentions(node, found = []) {
    const visit = (current, calleeOf) => {
      if (isFunctionLike(current)) return;
      const named = this.functionNamed(current);
      if (named && unwrap(current) === current) {
        if (!calleeOf) found.push({ ...named, node: current });
        return;
      }
      if (ts.isCallExpression(current) || ts.isNewExpression(current)) {
        const callee = this.calleeOf(current);
        if (callee) {
          // A call is a use of its own; its arguments are read on.
          for (const arg of current.arguments ?? []) visit(arg, false);
          return;
        }
      }
      ts.forEachChild(current, (child) => visit(child, false));
    };
    visit(node, false);
    return found;
  }

  /** The crypto function a call calls, or null. */
  calleeOf(call) {
    const callee = unwrap(call.expression);
    if (!callee) return null;
    const direct = this.functionNamed(callee);
    if (direct) return direct;
    const member = memberName(callee);
    if (member === 'call' || member === 'apply') {
      const target = this.functionNamed(callee.expression);
      if (target) return { ...target, via: target.via ?? `.${member}` };
    }
    if (member !== null && this.properties.has(member)) {
      const kept = this.properties.get(member);
      return { fn: kept.fn, via: kept.via ? `the property ${member}, made with ${kept.via}` : `the property ${member}` };
    }
    // `promisify(crypto.scrypt)(...)`, `crypto.scrypt.bind(crypto)(...)`
    if (ts.isCallExpression(callee)) {
      const inner = this.mentionsInCall(callee);
      if (inner) return { ...inner, via: inner.via ?? this.textOf(callee.expression) };
    }
    return null;
  }

  mentionsInCall(call) {
    if (this.calleeOf(call)) return null;
    const callee = unwrap(call.expression);
    if (memberName(callee) === 'bind') {
      const target = this.functionNamed(callee.expression);
      if (target) return target;
    }
    for (const arg of call.arguments) {
      const named = this.functionNamed(arg);
      if (named) return named;
    }
    return null;
  }

  textOf(node) {
    return node.getText(this.source).replace(/\s+/g, ' ');
  }

  /** One round of following bindings; true when a new name was bound. */
  bindRound() {
    let changed = false;
    for (const [local, imported, spec] of this.localImports) {
      if (this.functions.has(local)) continue;
      const target = this.resolveLocal?.(spec);
      const name = target?.exported.get(imported);
      const bound = name ? target.functions.get(name) : undefined;
      if (bound) {
        this.functions.set(local, { fn: bound.fn, via: bound.via ?? imported });
        changed = true;
      }
    }
    if (!this.canHoldUse()) return changed;
    const bind = (nameNode, init) => {
      if (!init) return;
      const value = unwrap(init);
      const loaded = loadedModule(value);
      if (ts.isIdentifier(nameNode)) {
        const network = this.networkOf(value);
        if (network.length > 0 && !this.networkModules.has(nameNode.text)) {
          this.networkModules.set(nameNode.text, network);
          changed = true;
        }
        if (ts.isIdentifier(value) && this.dependencyBindings.has(value.text) && !this.dependencyBindings.has(nameNode.text)) {
          this.dependencyBindings.set(nameNode.text, this.dependencyBindings.get(value.text));
          changed = true;
        }
      } else if (loaded !== null && ts.isObjectBindingPattern(nameNode)) {
        for (const element of nameNode.elements) {
          if (ts.isIdentifier(element.name)) this.bindOtherMember(loaded, element.name.text, (element.propertyName ?? element.name).getText(this.source));
        }
      }
      if (loaded !== null && CRYPTO_PACKAGE.test(loaded)) {
        const names = ts.isIdentifier(nameNode)
          ? [nameNode.text]
          : ts.isObjectBindingPattern(nameNode)
            ? nameNode.elements.filter((element) => ts.isIdentifier(element.name)).map((element) => element.name.text)
            : [];
        for (const name of names) {
          if (!this.packageBindings.has(name)) {
            this.packageBindings.set(name, loaded);
            changed = true;
          }
        }
        return;
      }
      if (ts.isIdentifier(nameNode)) {
        const name = nameNode.text;
        if (this.isNamespace(value) && !(ts.isIdentifier(value) && value.text === name)) {
          if (this.addTo(this.namespaces, name)) changed = true;
          return;
        }
        if (this.isSubtle(value)) {
          if (this.addTo(this.subtles, name)) changed = true;
          return;
        }
        if (isFunctionLike(value) || this.functions.has(name)) return;
        if (ts.isCallExpression(value) && this.calleeOf(value)) return;
        const mentioned = this.mentions(value)[0];
        if (mentioned) {
          const via = ts.isCallExpression(value) ? this.textOf(value.expression) : null;
          if (this.onlyRenames(value, mentioned)) this.aliasNodes.add(nameNode);
          this.functions.set(name, { fn: mentioned.fn, via: mentioned.via ?? via });
          changed = true;
        }
      } else if (ts.isObjectBindingPattern(nameNode)) {
        const fromNamespace = this.isNamespace(value);
        const fromSubtle = this.isSubtle(value);
        if (!fromNamespace && !fromSubtle) return;
        for (const element of nameNode.elements) {
          if (!ts.isIdentifier(element.name)) continue;
          const property = element.propertyName ?? element.name;
          const member = ts.isIdentifier(property) || ts.isStringLiteralLike(property) ? property.text : null;
          if (member === null) continue;
          if (fromSubtle) {
            if (!this.functions.has(element.name.text)) {
              this.functions.set(element.name.text, { fn: `subtle.${member}`, via: null });
              changed = true;
            }
          } else if (this.bindMember(element.name.text, member)) {
            changed = true;
          }
        }
      }
    };
    const keep = (holder, nameNode, init) => {
      const name =
        ts.isIdentifier(nameNode) || ts.isStringLiteralLike(nameNode) || ts.isPrivateIdentifier(nameNode) ? nameNode.text : null;
      const value = init ? unwrap(init) : undefined;
      if (name === null || !value || isFunctionLike(value) || this.properties.has(name)) return;
      if ((ts.isCallExpression(value) || ts.isNewExpression(value)) && this.calleeOf(value)) return;
      const mentioned = this.mentions(value)[0];
      if (!mentioned) return;
      const via = ts.isCallExpression(value) ? this.textOf(value.expression) : null;
      if (this.onlyRenames(value, mentioned)) this.aliasNodes.add(holder);
      this.properties.set(name, { fn: mentioned.fn, via: mentioned.via ?? via });
      changed = true;
    };
    for (const node of this.assignments()) {
      if (ts.isVariableDeclaration(node)) bind(node.name, node.initializer);
      else if (ts.isBinaryExpression(node)) {
        const left = unwrap(node.left);
        if (ts.isIdentifier(left)) bind(left, node.right);
        else if (ts.isPropertyAccessExpression(left)) keep(node, left.name, node.right);
        else if (ts.isElementAccessExpression(left)) keep(node, left.argumentExpression, node.right);
      } else if (ts.isPropertyDeclaration(node) || ts.isPropertyAssignment(node)) {
        keep(node, node.name, node.initializer);
      }
    }
    return changed;
  }

  /** Every node that gives a value a name, in source order; read once, since each round goes over them. */
  assignments() {
    if (!this.assignmentNodes) {
      this.assignmentNodes = [];
      const visit = (node) => {
        if (
          ts.isVariableDeclaration(node) || ts.isPropertyDeclaration(node) || ts.isPropertyAssignment(node) ||
          (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken)
        ) this.assignmentNodes.push(node);
        ts.forEachChild(node, visit);
      };
      visit(this.source);
    }
    return this.assignmentNodes;
  }

  /** Whether this file can hold a use: its text has a word one needs, or it was given an alias of another file. */
  canHoldUse() {
    this.hasNeededWord ??= USE_NEEDS.test(this.text);
    return this.hasNeededWord || this.functions.size > 0 || this.localNamespaces.size > 0;
  }

  /**
   * Whether an initializer holds the function itself, bound or promisified.
   * Any other expression may call the function there, so its line is listed
   * as a use as well as followed.
   */
  onlyRenames(value, mentioned) {
    if (mentioned.node === value) return true;
    if (!ts.isCallExpression(value) || this.mentionsInCall(value) === null) return false;
    return /(^|\.)promisify$/.test(this.textOf(value.expression)) || memberName(unwrap(value.expression)) === 'bind';
  }

  // -------------------------------------------------------------------------

  position(node) {
    const { line, character } = this.source.getLineAndCharacterOfPosition(node.getStart(this.source));
    return { line: line + 1, column: character + 1 };
  }

  /** The nearest named function, method or class around a node. */
  symbolOf(node) {
    for (let current = node.parent; current; current = current.parent) {
      if ((ts.isFunctionDeclaration(current) || ts.isMethodDeclaration(current)) && current.name) {
        const own = current.name.getText(this.source);
        const owner = ts.isMethodDeclaration(current) && ts.isClassLike(current.parent) && current.parent.name
          ? `${current.parent.name.text}.` : '';
        return owner + own;
      }
      if (ts.isConstructorDeclaration(current) && ts.isClassLike(current.parent) && current.parent.name) {
        return `${current.parent.name.text}.constructor`;
      }
      if ((ts.isArrowFunction(current) || ts.isFunctionExpression(current)) && current.parent) {
        const holder = current.parent;
        if (ts.isVariableDeclaration(holder) && ts.isIdentifier(holder.name)) return holder.name.text;
        if (ts.isPropertyAssignment(holder) || ts.isPropertyDeclaration(holder)) return holder.name.getText(this.source);
      }
      const command = isFunctionLike(current) ? this.commandOf(current) : null;
      if (command) return command;
      if (ts.isPropertyDeclaration(current) && ts.isClassLike(current.parent) && current.parent.name) {
        return `${current.parent.name.text}.${current.name.getText(this.source)}`;
      }
      if (ts.isVariableDeclaration(current) && ts.isIdentifier(current.name) && ts.isSourceFile(current.parent?.parent?.parent ?? current)) {
        return current.name.text;
      }
    }
    return '(module)';
  }

  /** `command check`, for the function a CLI command is given as its action. */
  commandOf(node) {
    const call = node.parent;
    if (!call || !ts.isCallExpression(call) || memberName(call.expression) !== 'action') return null;
    let name = null;
    const read = (chain) => {
      let current = chain;
      while (current && (ts.isCallExpression(current) || ts.isPropertyAccessExpression(current))) {
        if (ts.isCallExpression(current) && memberName(current.expression) === 'command' && current.arguments[0] && ts.isStringLiteralLike(current.arguments[0])) {
          return current.arguments[0].text.split(' ')[0];
        }
        current = current.expression;
      }
      if (current && ts.isIdentifier(current)) {
        const init = this.constantInitializer(current.text);
        if (init && init !== chain) return read(init);
      }
      return null;
    };
    name = read(call);
    return name === null ? null : `command ${name}`;
  }

  /** A literal the code states, the value of a constant of this file, or the expression. */
  valueOf(node, depth = 0) {
    const expr = unwrap(node);
    if (!expr) return { known: false, text: '' };
    if (ts.isStringLiteralLike(expr)) return { known: true, value: expr.text };
    if (ts.isNumericLiteral(expr)) return { known: true, value: Number(expr.text.replace(/_/g, '')) };
    if (expr.kind === ts.SyntaxKind.NullKeyword) return { known: true, value: null };
    if (ts.isIdentifier(expr) && expr.text === 'undefined') return { known: true, value: null };
    if (ts.isIdentifier(expr) && depth < 4) {
      const init = this.constantInitializer(expr.text);
      if (init) {
        const resolved = this.valueOf(init, depth + 1);
        if (resolved.known) return resolved;
      }
    }
    return { known: false, text: this.textOf(expr) };
  }

  constantInitializer(name) {
    if (!this.constants) {
      this.constants = new Map();
      for (const statement of this.source.statements) {
        if (!ts.isVariableStatement(statement)) continue;
        if (!(statement.declarationList.flags & ts.NodeFlags.Const)) continue;
        for (const declaration of statement.declarationList.declarations) {
          if (ts.isIdentifier(declaration.name) && declaration.initializer) {
            this.constants.set(declaration.name.text, declaration.initializer);
          }
        }
      }
    }
    return this.constants.get(name);
  }

  shown(value) {
    return value.known ? value.value : `\`${value.text}\``;
  }

  optionsOf(node, names) {
    const out = {};
    const expr = node ? unwrap(node) : undefined;
    if (!expr) return out;
    if (!ts.isObjectLiteralExpression(expr)) {
      out.options = `\`${this.textOf(expr)}\``;
      return out;
    }
    for (const property of expr.properties) {
      if (!ts.isPropertyAssignment(property)) continue;
      const key = property.name.getText(this.source);
      if (names.includes(key)) out[key] = this.shown(this.valueOf(property.initializer));
    }
    return out;
  }

  // -------------------------------------------------------------------------

  /** The algorithm and parameters a call into the platform module states. */
  describePlatform(fn, args) {
    const arg = (index) => (args[index] ? this.valueOf(args[index]) : { known: true, value: null });
    const base = fn.replace(/Sync$/, '');
    const parameters = {};
    let algorithm = null;
    switch (base) {
      case 'createHash':
      case 'hash':
      case 'createHmac': {
        const digest = arg(0);
        const name = digest.known ? digestName(digest.value) : `\`${digest.text}\``;
        algorithm = base === 'createHmac' ? `HMAC-${name}` : name;
        if (digest.known) Object.assign(parameters, digestParameters(digest.value));
        break;
      }
      case 'createCipheriv':
      case 'createDecipheriv': {
        const cipher = arg(0);
        if (cipher.known) {
          const parsed = cipherParameters(cipher.value);
          algorithm = parsed.algorithm;
          Object.assign(parameters, parsed.parameters);
        } else {
          algorithm = `\`${cipher.text}\``;
        }
        Object.assign(parameters, this.optionsOf(args[3], ['authTagLength']));
        break;
      }
      case 'createSign':
      case 'createVerify': {
        const name = arg(0);
        algorithm = name.known ? String(name.value) : `\`${name.text}\``;
        break;
      }
      case 'sign':
      case 'verify': {
        const digest = arg(0);
        if (!digest.known) parameters.digest = `\`${digest.text}\``;
        else if (digest.value !== null) parameters.digest = digestName(digest.value);
        break;
      }
      case 'scrypt': {
        algorithm = 'scrypt';
        parameters.keyBytes = this.shown(arg(2));
        Object.assign(parameters, this.optionsOf(args[3], ['N', 'r', 'p', 'cost', 'blockSize', 'parallelization']));
        break;
      }
      case 'pbkdf2': {
        const digest = arg(4);
        algorithm = `PBKDF2-HMAC-${digest.known ? digestName(digest.value) : `\`${digest.text}\``}`;
        parameters.iterations = this.shown(arg(2));
        parameters.keyBytes = this.shown(arg(3));
        break;
      }
      case 'hkdf': {
        const digest = arg(0);
        algorithm = `HKDF-${digest.known ? digestName(digest.value) : `\`${digest.text}\``}`;
        parameters.keyBytes = this.shown(arg(4));
        break;
      }
      case 'argon2': {
        algorithm = String(this.shown(arg(0)));
        Object.assign(parameters, this.optionsOf(args[1], ['memory', 'passes', 'parallelism', 'tagLength']));
        break;
      }
      case 'generateKeyPair':
      case 'generateKey': {
        const type = arg(0);
        algorithm = type.known ? keyTypeName(type.value) : `\`${type.text}\``;
        if (type.known && /^(ed|x)(25519|448)$/i.test(String(type.value))) parameters.curve = keyTypeName(type.value);
        Object.assign(parameters, this.optionsOf(args[1], ['modulusLength', 'namedCurve', 'length']));
        break;
      }
      case 'randomBytes': {
        algorithm = 'platform random generator';
        parameters.bytes = this.shown(arg(0));
        break;
      }
      case 'randomFill':
      case 'randomInt':
      case 'randomUUID':
      case 'getRandomValues':
        algorithm = 'platform random generator';
        break;
      case 'timingSafeEqual':
        algorithm = 'constant-time comparison';
        break;
      case 'createECDH': {
        algorithm = 'ECDH';
        parameters.curve = this.shown(arg(0));
        break;
      }
      case 'publicEncrypt':
      case 'privateDecrypt':
      case 'privateEncrypt':
      case 'publicDecrypt':
        algorithm = 'RSA';
        break;
      default:
        if (fn.startsWith('subtle.')) {
          const index = fn === 'subtle.importKey' || fn === 'subtle.unwrapKey' ? 2 : 0;
          const spec = args[index] ? unwrap(args[index]) : undefined;
          if (spec && ts.isObjectLiteralExpression(spec)) {
            const read = this.optionsOf(spec, ['name', 'hash', 'length', 'namedCurve', 'iterations', 'modulusLength']);
            if (read.name !== undefined) algorithm = String(read.name);
            delete read.name;
            Object.assign(parameters, read);
          } else if (spec) {
            algorithm = String(this.shown(this.valueOf(spec)));
          }
        }
    }
    return { algorithm, parameters };
  }

  /** Every use in this file, in source order. */
  uses() {
    if (!this.canHoldUse()) return [];
    const found = [];
    const add = (node, use) => {
      found.push({ file: this.file, ...this.position(node), symbol: this.symbolOf(node), ...use });
    };
    const aliasDeclarations = this.aliasNodes;

    const platformUse = (node, named, args, form) => {
      const row = own(PLATFORM, named.fn);
      const { algorithm, parameters } = this.describePlatform(named.fn, args);
      add(node, {
        source: 'platform crypto module',
        by: NODE_CRYPTO,
        api: named.fn,
        call: form === 'mention' ? `${named.fn} (named, not called here)` : named.via ? `${named.fn} through ${named.via}` : named.fn,
        operation: row ? row[0] : NOT_CLASSIFIED,
        primitive: row ? row[1] : 'unknown',
        functions: row ? row[2] : ['unknown'],
        algorithm,
        parameters,
      });
    };

    const dependencyUse = (node, dependency, api, row, call) => {
      add(node, {
        source: dependency,
        by: row?.by ?? dependency,
        api,
        call,
        operation: row?.operation ?? NOT_CLASSIFIED,
        primitive: row?.primitive ?? 'unknown',
        functions: row?.functions ?? ['unknown'],
        algorithm: row?.algorithm ?? NOT_CLASSIFIED,
        parameters: { ...(row?.parameters ?? {}), ...(row?.note ? { note: row.note } : {}) },
        ...(row?.kind ? { kind: row.kind } : {}),
        ...(row?.family ? { family: row.family } : {}),
      });
    };
    const connectionUse = (node, connection, call) => {
      add(node, {
        source: 'platform network modules',
        by: connection.api === 'fetch' ? 'fetch' : 'the network modules',
        api: connection.api,
        call,
        operation: 'connect',
        primitive: 'other',
        functions: ['other'],
        algorithm: connection.algorithm,
        parameters: connection.parameters,
        family: 'transport',
        kind: connection.algorithm.startsWith(TLS) ? NOT_VERIFIED : NO_CRYPTOGRAPHY,
      });
    };
    const usesNetwork = this.networkModules.size > 0 || this.networkFunctions.size > 0;

    const nobleLoaded = [...this.modules].some((spec) => spec.startsWith(NOBLE_PQ));
    const dependencyTables = Object.entries(DEPENDENCY_CALLS).filter(([name]) =>
      [...this.modules].some((spec) => spec === name || spec.startsWith(`${name}/`)),
    );

    const visit = (node) => {
      if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier)) {
        // A re-export hands the package's own cryptography to whoever imports this file.
        const dependency = dependencyOf(node.moduleSpecifier.text);
        const row = dependency && !node.exportClause ? own(DEPENDENCY_CALLS[dependency], 'export *') : undefined;
        if (row) dependencyUse(node, dependency, 'export *', row, `export * from '${node.moduleSpecifier.text}'`);
      }
      if (usesNetwork && ts.isPropertyAssignment(node) && TLS_OPTION_LINES.has(node.name.getText(this.source)) && !this.insideConnection(node)) {
        const option = node.name.getText(this.source);
        connectionUse(node, { api: option, algorithm: TLS, parameters: { [option]: this.shown(this.valueOf(node.initializer)) } }, option);
      }
      if (ts.isIdentifier(node) && this.isDependencyMention(node)) {
        const { dependency, name } = this.dependencyBindings.get(node.text);
        const called = (ts.isCallExpression(node.parent) || ts.isNewExpression(node.parent)) && node.parent.expression === node;
        dependencyUse(called ? node.parent : node, dependency, name, own(DEPENDENCY_CALLS[dependency], name), called ? name : `${name} (named, not called here)`);
      }
      if (ts.isIdentifier(node) && this.isHandedOnFetch(node)) {
        connectionUse(node, { api: 'fetch', algorithm: TLS_BY_ADDRESS, parameters: {} }, 'fetch (named, not called here)');
      }
      if (ts.isPropertyAccessExpression(node) && /^DEFAULT_/.test(node.name.text) && this.networkOf(node.expression).includes('tls')) {
        connectionUse(node, { api: `tls.${node.name.text}`, algorithm: TLS, parameters: {} }, `tls.${node.name.text}`);
      }
      if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
        const connection = this.connection(node);
        if (connection) connectionUse(node, connection, connection.api);
        const named = this.calleeOf(node);
        if (named) {
          platformUse(node, named, node.arguments ?? [], 'call');
          for (const arg of node.arguments ?? []) visit(arg);
          // A chain such as createHash(..).update(..) is read through its receiver.
          return;
        }
        const callee = unwrap(node.expression);
        const member = callee ? memberName(callee) : null;
        if (callee && member === null && this.packageOf(callee)) this.packageUse(add, node, callee);
        if (member !== null) {
          const receiver = this.textOf(callee.expression);
          const ofDependency = dependencyTables.flatMap(([dependency, table]) =>
            Object.entries(table)
              .filter(([api, row]) => row.receiver && api.split('.')[1] === member && row.receiver.test(receiver))
              .map(([api, row]) => [dependency, api, row]));
          if (ofDependency.length > 0) {
            for (const [dependency, api, row] of ofDependency) dependencyUse(node, dependency, api, row, `${receiver}.${member}`);
          } else if (nobleLoaded && own(NOBLE_METHODS, member)) {
            const algorithm = this.nobleAlgorithm(callee.expression);
            const [operation, functions] = NOBLE_METHODS[member];
            add(node, {
              source: NOBLE_PQ,
              by: NOBLE_PQ,
              api: `${algorithm ? algorithm.object : 'unknown'}.${member}`,
              call: `${receiver}.${member}`,
              operation,
              primitive: algorithm ? algorithm.primitive : 'unknown',
              functions,
              algorithm: algorithm ? algorithm.name : NOT_CLASSIFIED,
              parameters: algorithm ? { parameterSet: algorithm.name } : {},
              kind: 'post-quantum',
            });
          } else if (this.packageOf(callee)) {
            this.packageUse(add, node, callee);
          }
        }
      } else if (!isFunctionLike(node)) {
        const named = this.functionNamed(node);
        if (named && unwrap(node) === node) {
          const parent = node.parent;
          const isCallee = parent && (ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.expression === node;
          const declares = this.declaringAlias(node, aliasDeclarations);
          const isName =
            parent &&
            ((ts.isVariableDeclaration(parent) && parent.name === node) ||
              (ts.isBindingElement(parent)) ||
              ts.isImportSpecifier(parent) ||
              ts.isExportSpecifier(parent) ||
              (ts.isPropertyAccessExpression(parent) && parent.name === node) ||
              (ts.isBinaryExpression(parent) && parent.left === node) ||
              ts.isTypeQueryNode(parent) ||
              ts.isShorthandPropertyAssignment(parent) === false && ts.isPropertyAssignment(parent) && parent.name === node);
          if (!isCallee && !declares && !isName && !this.inType(node)) {
            platformUse(node, named, [], 'mention');
            return;
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    return found;
  }

  /** Whether an identifier names a function of a first-party package, outside a declaration's name and a type. */
  isDependencyMention(node) {
    return this.dependencyBindings.has(node.text) && this.isValueMention(node);
  }

  isHandedOnFetch(node) {
    if (node.text !== 'fetch' || !this.isValueMention(node)) return false;
    const parent = node.parent;
    if ((ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.expression === node) return false;
    if (ts.isTypeOfExpression(parent)) return false;
    return this.isGlobalFetch(node);
  }

  isValueMention(node) {
    const parent = node.parent;
    if (!parent || this.inType(node)) return false;
    if (ts.isImportSpecifier(parent) || ts.isExportSpecifier(parent) || ts.isImportClause(parent) || ts.isBindingElement(parent)) return false;
    if ((ts.isPropertyAccessExpression(parent) || ts.isPropertyAssignment(parent) || ts.isVariableDeclaration(parent) || ts.isPropertyDeclaration(parent) ||
      ts.isPropertySignature(parent) || ts.isMethodDeclaration(parent) || ts.isMethodSignature(parent) || ts.isParameter(parent) || ts.isFunctionDeclaration(parent)) && parent.name === node) return false;
    return true;
  }

  /** Whether an option sits in the arguments of a call that is itself listed with its options. */
  insideConnection(node) {
    const object = node.parent;
    const call = object?.parent;
    return Boolean(call && ts.isCallExpression(call) && call.arguments.includes(object) && this.connection(call));
  }

  /** The algorithms, key formats, keys and tokens the texts and patterns of this file name, with the lines. */
  namedInTexts(shapes = []) {
    const found = new Map();
    const note = (name, node) => {
      if (!found.has(name)) found.set(name, []);
      found.get(name).push(this.position(node).line);
    };
    const visit = (node) => {
      const isPattern = ts.isRegularExpressionLiteral(node);
      const text = isPattern || ts.isStringLiteralLike(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)
        ? node.text : null;
      if (text !== null && !this.isModuleName(node) && !this.isAlgorithmArgument(node)) {
        for (const [name, pattern, where] of [...NAMED_IN_TEXT, ...SECRET_IN_TEXT]) {
          if ((where !== IN_PATTERNS_ONLY || isPattern) && pattern.test(text)) note(name, node);
        }
        for (const [label, guards] of shapes) if (guards.some((guard) => holdsGuard(text, guard))) note(label, node);
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    return found;
  }

  isModuleName(node) {
    const parent = node.parent;
    return ts.isImportDeclaration(parent) || ts.isExportDeclaration(parent) || (ts.isCallExpression(parent) && loadedModule(parent) !== null);
  }

  /** `'sha256'` in `createHash('sha256')`: part of a use, which is listed as one. */
  isAlgorithmArgument(node) {
    const parent = node.parent;
    return ts.isCallExpression(parent) && this.calleeOf(parent) !== null;
  }

  /** The crypto package a callee expression starts from, or undefined. */
  packageOf(callee) {
    let root = unwrap(callee);
    while (root && (ts.isPropertyAccessExpression(root) || ts.isElementAccessExpression(root) || ts.isCallExpression(root))) {
      root = unwrap(root.expression);
    }
    return root && ts.isIdentifier(root) ? this.packageBindings.get(root.text) : undefined;
  }

  packageUse(add, node, callee) {
    const text = this.textOf(callee);
    const algorithm = this.nobleAlgorithm(callee);
    add(node, {
      source: this.packageOf(callee),
      by: this.packageOf(callee),
      api: text,
      call: text,
      operation: NOT_CLASSIFIED,
      primitive: 'unknown',
      functions: ['unknown'],
      algorithm: algorithm ? algorithm.name : NOT_CLASSIFIED,
      parameters: {},
    });
  }

  inType(node) {
    for (let current = node.parent; current; current = current.parent) {
      if (ts.isTypeNode(current)) return true;
      if (ts.isStatement(current)) return false;
    }
    return false;
  }

  /** Whether a mention sits in the initializer that makes a name an alias. */
  declaringAlias(node, aliasDeclarations) {
    for (let current = node.parent; current; current = current.parent) {
      if (isFunctionLike(current)) return false;
      if (aliasDeclarations.has(current)) return true;
      if (ts.isVariableDeclaration(current)) return aliasDeclarations.has(current.name) || ts.isObjectBindingPattern(current.name);
      if (ts.isBinaryExpression(current) && current.operatorToken.kind === ts.SyntaxKind.EqualsToken && aliasDeclarations.has(unwrap(current.left))) return true;
      if (ts.isStatement(current)) return false;
    }
    return false;
  }

  /** The @noble/post-quantum algorithm object a receiver expression leads to. */
  nobleAlgorithm(receiver) {
    const read = (text) => {
      const match = NOBLE_ALGORITHM.exec(text);
      if (!match) return null;
      const kinds = { ml_dsa: ['ML-DSA', 'signature'], ml_kem: ['ML-KEM', 'kem'], slh_dsa: ['SLH-DSA', 'signature'] };
      const [label, primitive] = kinds[match[1]];
      return { object: match[0], name: `${label}-${match[2].replace(/_/g, '-').toUpperCase()}`, primitive };
    };
    const text = this.textOf(receiver);
    const direct = read(text);
    if (direct) return direct;
    let root = unwrap(receiver);
    while (root && (ts.isCallExpression(root) || ts.isPropertyAccessExpression(root))) root = unwrap(root.expression);
    if (!root || !ts.isIdentifier(root)) return null;
    let declared = null;
    const visit = (node) => {
      if (declared) return;
      if ((ts.isFunctionDeclaration(node) || ts.isVariableDeclaration(node)) && node.name && ts.isIdentifier(node.name) && node.name.text === root.text) {
        const body = ts.isFunctionDeclaration(node) ? node.body : node.initializer;
        if (body) declared = read(body.getText(this.source).replace(/\/\/.*$/gm, ''));
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    return declared;
  }
}

const DIGESTS = {
  sha1: ['SHA-1', 160], 'sha-1': ['SHA-1', 160], sha224: ['SHA-224', 224], sha256: ['SHA-256', 256],
  'sha-256': ['SHA-256', 256], sha384: ['SHA-384', 384], 'sha-384': ['SHA-384', 384], sha512: ['SHA-512', 512],
  'sha-512': ['SHA-512', 512], md5: ['MD5', 128], 'sha3-256': ['SHA3-256', 256], 'sha3-512': ['SHA3-512', 512],
};

function digestName(value) {
  const known = own(DIGESTS, String(value).toLowerCase());
  return known ? known[0] : String(value);
}

function digestParameters(value) {
  const known = own(DIGESTS, String(value).toLowerCase());
  return known ? { digestBits: known[1] } : {};
}

function cipherParameters(value) {
  const match = /^([a-z0-9]+?)-?(128|192|256)?-([a-z0-9]+)$/i.exec(String(value));
  if (!match) return { algorithm: String(value), parameters: {} };
  const parameters = {};
  if (match[2]) parameters.keyBits = Number(match[2]);
  parameters.mode = match[3].toUpperCase();
  return { algorithm: String(value).toUpperCase(), parameters };
}

function keyTypeName(value) {
  const names = { ed25519: 'Ed25519', ed448: 'Ed448', x25519: 'X25519', x448: 'X448', rsa: 'RSA', 'rsa-pss': 'RSA-PSS', ec: 'EC', dsa: 'DSA', dh: 'DH', hmac: 'HMAC', aes: 'AES' };
  return own(names, String(value).toLowerCase()) ?? String(value);
}

// ---------------------------------------------------------------------------
// The whole program
// ---------------------------------------------------------------------------

function resolveSpecifier(fromFile, spec, scans) {
  const base = path.posix.normalize(path.posix.join(path.posix.dirname(fromFile), spec));
  const stem = base.replace(/\.[cm]?js$/, '');
  for (const candidate of [base, `${stem}.ts`, `${stem}.mts`, `${stem}.mjs`, `${stem}.js`, `${base}/index.ts`]) {
    if (scans.has(candidate)) return scans.get(candidate);
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Workflow files, shell scripts and Dockerfiles
// ---------------------------------------------------------------------------

const UNNAMED_SIGNATURE = 'signature by an outside service';

/** What a line of a script runs. The first group, where a pattern has one, is the digest. */
const SCRIPT_LINES = [
  { api: 'npm publish --provenance', pattern: /\bnpm publish\b.*--provenance\b/, operation: 'sign', primitive: 'signature', functions: ['sign'], algorithm: `${NOT_VERIFIED} (chosen by npm and its signing service)`, by: 'npm', family: UNNAMED_SIGNATURE, kind: NOT_VERIFIED },
  { api: 'id-token: write', pattern: /\bid-token:\s*write\b/, operation: 'ask for a signed token', primitive: 'signature', functions: ['other'], algorithm: `${NOT_VERIFIED} (chosen by the identity provider)`, by: 'the workflow runner', family: UNNAMED_SIGNATURE, kind: NOT_VERIFIED },
  { api: 'digest command', pattern: /\bsha(1|224|256|384|512)sum\b/, digest: true, by: 'the runner\'s digest command' },
  { api: 'digest command', pattern: /\bshasum\s+-a\s*(1|224|256|384|512)\b/, digest: true, by: 'the runner\'s digest command' },
  { api: 'openssl dgst', pattern: /\bopenssl\s+dgst\s+-sha(1|224|256|384|512)\b/, digest: true, by: 'openssl' },
  { api: 'createHash', pattern: /\bcreateHash\(\s*["']sha(1|224|256|384|512)["']/, digest: true, by: NODE_CRYPTO },
  { api: 'signing command', pattern: /(?:^|[\s;&|(])(?:cosign|gpg2?|minisign|signify|ssh-keygen|slsa-verifier)\s/ },
  { api: 'openssl', pattern: /\bopenssl\s+(?!dgst\s+-sha|base64\b)/ },
];

/** The uses of one script: comment lines are left out, a step is named by its `name:`. */
function usesOfScript(file, text) {
  const uses = [];
  let symbol = '(script)';
  text.split('\n').forEach((line, index) => {
    const step = /^\s*-?\s*name:\s*(.+?)\s*$/.exec(line);
    if (step && /\.ya?ml$/.test(file)) symbol = step[1].replace(/^(["'])(.*)\1$/, '$2');
    const job = /^ {2}([\w-]+):\s*$/.exec(line);
    if (job && /\.ya?ml$/.test(file)) symbol = `job ${job[1]}`;
    if (/^\s*#/.test(line)) return;
    for (const row of SCRIPT_LINES) {
      const match = row.pattern.exec(line);
      if (!match) continue;
      const digest = row.digest ? `sha${match[1]}` : null;
      uses.push({
        file, line: index + 1, column: match.index + 1, symbol,
        source: 'script', by: row.by ?? 'the runner\'s own tool', api: row.api, call: row.api,
        operation: digest ? 'hash' : row.operation ?? NOT_CLASSIFIED,
        primitive: digest ? 'hash' : row.primitive ?? 'unknown',
        functions: digest ? ['digest'] : row.functions ?? ['unknown'],
        algorithm: digest ? digestName(digest) : row.algorithm ?? NOT_CLASSIFIED,
        parameters: digest ? digestParameters(digest) : {},
        ...(row.family ? { family: row.family } : {}),
        ...(row.kind ? { kind: row.kind } : {}),
      });
    }
  });
  return uses;
}

/** What the text of a file holds when it has a use: each way into a module or package of the tables above. */
const USE_NEEDS = new RegExp(
  ['crypto', 'fetch', 'subtle', String.raw`["'\x60](?:node:)?(?:https?|http2|tls|net)["'\x60]`, ...Object.keys(DEPENDENCY_CALLS),
    ...CRYPTO_PACKAGE.source.replace(/^\^\(|\)$/g, '').split('|').map((name) => name.replace(/\$$/, ''))].join('|'),
);

/** The uses of the tree under `root`, and the files listed apart, without the recorded facts. */
export function scan(root = REPO_ROOT) {
  const files = listFiles(root);
  const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');
  const scans = new Map();
  const bindAll = () => {
    for (let round = 0; round < 8; round++) {
      let changed = false;
      for (const fileScan of scans.values()) if (fileScan.bindRound()) changed = true;
      if (!changed) break;
    }
  };
  const add = (file, text) => {
    const fileScan = new FileScan(file, text);
    fileScan.resolveLocal = (spec) => resolveSpecifier(file, spec, scans);
    scans.set(file, fileScan);
  };
  for (const file of files.code) if (roleOf(file) === 'program') add(file, read(file));
  bindAll();
  // A test file is parsed only when its text holds a word that a use needs: the
  // name of a module or package of the tables, `fetch`, or an exported alias.
  const aliases = [...scans.values()].flatMap((fileScan) => [...fileScan.exported].filter(([, local]) => fileScan.functions.has(local)).map(([name]) => name));
  for (const file of files.code) {
    if (roleOf(file) === 'program') continue;
    const text = read(file);
    if (USE_NEEDS.test(text) || aliases.some((name) => text.includes(name))) add(file, text);
  }
  bindAll();
  const uses = [];
  const apart = [];
  const shapes = shapesOfRegistry(root);
  const setApart = (file, role, found) => {
    if (found.size === 0) return;
    const names = [...found.keys()].sort();
    apart.push({ file, role, names, lines: Object.fromEntries(names.map((name) => [name, found.get(name)])) });
  };
  for (const [file, fileScan] of scans) {
    if (roleOf(file) === 'program') {
      uses.push(...fileScan.uses());
      setApart(file, NAMED_NOT_USED, fileScan.namedInTexts(shapes));
      continue;
    }
    const calls = new Map();
    for (const use of fileScan.uses()) {
      if (use.kind === NO_CRYPTOGRAPHY) continue; // a local HTTP server or socket of a test
      const name = `${use.operation}: ${use.algorithm ?? 'set by the key'}`;
      calls.set(name, [...(calls.get(name) ?? []), use.line]);
    }
    setApart(file, TEST_CODE, calls);
  }
  for (const file of files.text) uses.push(...usesOfScript(file, read(file)));
  for (const file of files.vendored) {
    const found = new Map();
    read(file).split('\n').forEach((line, index) => {
      for (const [name, pattern] of NAMED_IN_TEXT) if (pattern.test(line)) found.set(name, [...(found.get(name) ?? []), index + 1]);
    });
    setApart(file, VENDORED, found);
  }
  const byFile = (a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0);
  uses.sort((a, b) => byFile(a, b) || a.line - b.line || a.column - b.column);
  apart.sort(byFile);
  return { uses, apart };
}

const NAMED_NOT_USED = 'detection rule or message';
const TEST_CODE = 'test code or fixture';
const VENDORED = 'vendored file';

// ---------------------------------------------------------------------------
// Libraries: the version of the lockfile, and what the files of that version name
// ---------------------------------------------------------------------------

const BEYOND_CLASSICAL = [
  ['ML-DSA', /\bml[-_]?dsa[-_]?(44|65|87)\b/gi], ['ML-KEM', /\bml[-_]?kem[-_]?(512|768|1024)\b/gi], ['SLH-DSA', /\bslh[-_]?dsa(?=[-_]|\b)/gi],
];

function filesOfPackage(dir) {
  const found = [];
  const walk = (current) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const child = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (entry.name !== 'node_modules') walk(child);
      } else if (entry.isFile() && /\.[cm]?[jt]s$/.test(entry.name)) found.push(child);
    }
  };
  walk(dir);
  return found;
}

/** The post-quantum and hybrid algorithms the installed files of a package name. */
function offerOf(root, key, version) {
  for (const base of [root, REPO_ROOT]) {
    const dir = path.join(base, key);
    let installed;
    try {
      installed = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')).version;
    } catch {
      continue;
    }
    if (installed !== version) continue;
    const names = new Set();
    let hybrid = false;
    for (const file of filesOfPackage(dir)) {
      const text = fs.readFileSync(file, 'utf8');
      for (const [family, pattern] of BEYOND_CLASSICAL) {
        for (const match of text.matchAll(pattern)) names.add(match[1] ? `${family}-${match[1]}` : family);
      }
      if (/\b(?:hybrid(?:Sign|Verify)|(?:sign|verify)Hybrid|createHybrid)\w*/.test(text)) hybrid = true;
    }
    const sorted = [...names].sort((a, b) => a.localeCompare(b, 'en', { numeric: true }));
    if (hybrid) sorted.push('a signature made of a classical and a post-quantum one');
    return sorted.length > 0 ? `its files name ${sorted.join(', ')}` : 'its files name no post-quantum or hybrid algorithm';
  }
  return NOT_VERIFIED;
}

/** Every package of the lockfile that does cryptography for this code, with who asks for it. */
function librariesOf(root) {
  const lockPath = path.join(root, 'package-lock.json');
  if (!fs.existsSync(lockPath)) return { libraries: [], integrity: [] };
  const packages = JSON.parse(fs.readFileSync(lockPath, 'utf8')).packages ?? {};
  const libraries = [];
  const nameOf = (key) => key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);
  /** The copy of a package that another one loads: the nearest node_modules above it. */
  const resolved = (from, name) => {
    for (let at = from; ; at = at.includes('/node_modules/') ? at.slice(0, at.lastIndexOf('/node_modules/')) : '') {
      const key = `${at === '' ? '' : `${at}/`}node_modules/${name}`;
      if (Object.hasOwn(packages, key)) return key;
      if (at === '') return undefined;
    }
  };
  for (const [key, entry] of Object.entries(packages)) {
    if (key === '') continue;
    const name = nameOf(key);
    if (!CRYPTO_PACKAGE.test(name) && !own(DEPENDENCY_CALLS, name) && !/^@opena2a\/atx-verify$/.test(name)) continue;
    const askedBy = Object.entries(packages)
      .filter(([other, { dependencies, devDependencies }]) =>
        (Object.hasOwn(dependencies ?? {}, name) || Object.hasOwn(devDependencies ?? {}, name)) && resolved(other, name) === key)
      .map(([other]) => (other === '' ? 'this package' : nameOf(other)));
    const top = key === `node_modules/${name}`;
    libraries.push({
      name, version: entry.version, askedBy: [...new Set(askedBy)].sort(), top,
      offers: offerOf(root, key, entry.version),
    });
  }
  libraries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.version < b.version ? -1 : 1));
  const integrity = new Set();
  for (const entry of Object.values(packages)) if (entry.integrity) for (const part of entry.integrity.split(/\s+/)) integrity.add(part.split('-')[0]);
  return { libraries, integrity: [...integrity].sort() };
}

// ---------------------------------------------------------------------------
// The recorded facts
// ---------------------------------------------------------------------------

/** How long what a use protects has to stay trusted, from the shortest to the longest. */
const TRUSTED = {
  connection: 'one connection or request',
  run: 'one run',
  days: 'days',
  release: 'until the next release',
  kept: 'as long as the data is kept',
  years: 'years, with no set end',
};

const FAMILIES = [
  'classical signature', UNNAMED_SIGNATURE, 'post-quantum', 'hybrid', 'symmetric', 'hash', 'key derivation', 'transport', 'key agreement', 'random', 'comparison',
];

const POST_QUANTUM = /\b(ML-DSA|ML-KEM|SLH-DSA)\b/;

const CANNOT_REPLACE = 'Cannot be replaced without breaking old records';

/** What holds for every use of an operation, where a record says nothing else. */
const BY_OPERATION = {
  random: { replace: 'Another generator can be called in its place; nothing reads back how the bytes were made.' },
  connect: {
    trusted: 'connection',
    replace: 'The code names no version, key exchange or suite, so a Node.js that offers another uses it without a change here.',
  },
};

function familyOf(use) {
  if (use.family) return use.family;
  if (use.kind === 'post-quantum' || use.kind === 'hybrid') return use.kind;
  switch (use.operation) {
    case 'hash': return 'hash';
    case 'mac': case 'encrypt': case 'decrypt': return 'symmetric';
    case 'derive key': return 'key derivation';
    case 'sign': case 'verify': case 'generate key': case 'read key': return 'classical signature';
    case 'agree key': case 'encapsulate key': case 'decapsulate key': return 'key agreement';
    case 'random': return 'random';
    case 'compare': return 'comparison';
    default: return NOT_CLASSIFIED;
  }
}

/** The uses of the tree under `root`, each with its recorded facts, and what is listed apart. */
export function inventory(root = REPO_ROOT) {
  const { uses, apart } = scan(root);
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const { libraries, integrity } = librariesOf(root);
  const versionOf = (name) => libraries.find((library) => library.name === name && library.top)?.version;
  const libraryText = (use) => {
    const platform = `of Node.js${manifest.engines?.node ? ` (${manifest.engines.node})` : ''}`;
    if (use.source === 'platform network modules') return `${use.by} ${platform}`;
    const named = (name) => (name === NODE_CRYPTO ? `the crypto module ${platform}` : `${name} ${versionOf(name) ?? `(version ${NOT_VERIFIED})`}`);
    if (use.source === 'script') return use.by === NODE_CRYPTO ? `the crypto module of the runner's Node.js (version ${NOT_VERIFIED})` : `${use.by} (version ${NOT_VERIFIED})`;
    const provider = use.by.split(', ').map(named).join(' and ');
    return own(DEPENDENCY_CALLS, use.source) && use.source !== use.by ? `${named(use.source)}, through ${provider}` : provider;
  };
  const recordsPath = path.join(root, USES_PATH);
  const records = fs.existsSync(recordsPath) ? JSON.parse(fs.readFileSync(recordsPath, 'utf8')) : {};
  const matched = new Set();
  const callsSoFar = new Map();
  for (const use of uses) {
    const key = `${use.symbol}/${use.api}`;
    // `<key>#2` is the record of the second such call of that function in source
    // order, for two calls whose results are kept in different places.
    const nth = (callsSoFar.get(`${use.file} ${key}`) ?? 0) + 1;
    callsSoFar.set(`${use.file} ${key}`, nth);
    const ofFile = own(records, use.file) ?? {};
    const recordKey = Object.hasOwn(ofFile, `${key}#${nth}`) ? `${key}#${nth}` : key;
    const record = own(ofFile, recordKey);
    if (record) matched.add(`${use.file} ${recordKey}`);
    use.key = key;
    use.library = libraryText(use);
    use.offers = use.source === 'script' || use.source.startsWith('platform ')
      ? NOT_VERIFIED
      : [...new Set([use.source, ...use.by.split(', ')])]
        .map((name) => `${name}: ${libraries.find((library) => library.name === name && library.top)?.offers ?? NOT_VERIFIED}`).join('; ');
    if (use.algorithm === null) {
      use.algorithm = record?.keyAlgorithm ? record.keyAlgorithm : 'set by the key';
      if (record?.keyAlgorithm) use.parameters = { ...use.parameters, algorithmFrom: 'the key; the call names none' };
    }
    const general = own(BY_OPERATION, use.operation) ?? {};
    use.protects = record?.protects ?? NOT_RECORDED;
    use.trusted = (record && own(TRUSTED, record.trusted ?? general.trusted)) ?? NOT_RECORDED;
    let replace = record?.replace ?? (record ? general.replace : undefined) ?? NOT_RECORDED;
    if (!record) {
      use.namedIn = NOT_RECORDED;
      use.replaceable = NOT_RECORDED;
    } else if (record.namedIn) {
      use.namedIn = `named in ${record.namedIn}`;
      use.replaceable = 'yes';
    } else if (record.namedNotVerified) {
      use.namedIn = record.namedNotVerified;
      use.replaceable = NOT_VERIFIED;
    } else if (use.operation === 'random') {
      use.namedIn = 'random bytes read the same whichever generator made them';
      use.replaceable = 'yes';
    } else if (use.operation === 'compare') {
      use.namedIn = 'a comparison produces no data';
      use.replaceable = 'yes';
    } else if (use.operation === 'connect') {
      use.namedIn = use.algorithm.startsWith('none') ? 'the connection uses no cryptography' : 'the handshake of each connection names the version and the suite';
      use.replaceable = 'yes';
      if (use.algorithm.startsWith('none') && !record.replace) replace = 'There is no algorithm to replace: an https address in its place would add TLS.';
    } else if (record.kept === false) {
      use.namedIn = record.why ?? 'nothing made here is read back after the process ends';
      use.replaceable = 'yes';
    } else {
      use.namedIn = record.why ?? 'the data does not name the algorithm';
      use.replaceable = 'no';
      replace = replace === NOT_RECORDED ? replace : `${CANNOT_REPLACE}: ${replace}`;
    }
    use.replace = replace;
    use.kind = use.kind ?? (POST_QUANTUM.test(use.algorithm) ? 'post-quantum' : 'classical only');
    use.family = familyOf(use);
  }
  const stale = [];
  for (const [file, byKey] of Object.entries(records)) {
    if (file.startsWith('//')) continue;
    for (const key of Object.keys(byKey)) if (!matched.has(`${file} ${key}`)) stale.push(`${file} ${key}`);
  }
  return { uses, apart, libraries, integrity, stale, manifest };
}

/** The counts and the longest-trusted uses, for the top of the page and the document. */
export function summarize(uses) {
  const families = {};
  for (const family of [...FAMILIES, NOT_CLASSIFIED]) {
    const count = uses.filter((use) => use.family === family).length;
    if (count > 0 || FAMILIES.indexOf(family) < 8 && family !== NOT_CLASSIFIED) families[family] = count;
  }
  const span = (use) => Object.values(TRUSTED).indexOf(use.trusted);
  const rank = (use) => {
    const at = FAMILIES.indexOf(use.family);
    if (at < 0) return FAMILIES.length;
    return at <= FAMILIES.indexOf('hybrid') ? 0 : at;
  };
  const longest = [];
  const ordered = uses.map((use, index) => ({ use, index })).sort((a, b) => span(b.use) - span(a.use) || rank(a.use) - rank(b.use) || a.index - b.index);
  for (const { use } of ordered) {
    if (longest.length === 3) break;
    if (!longest.some((other) => other.protects === use.protects)) longest.push(use);
  }
  return { families, noWayOut: uses.filter((use) => use.replaceable === 'no').length, longest };
}

function parametersText(parameters) {
  return Object.entries(parameters)
    .map(([name, value]) => `${name}=${value}`)
    .join(', ');
}

const refOf = (use) => `crypto:${use.file}:${use.line}:${use.column}`;

function cryptoProperties(use) {
  if (use.family === 'transport') {
    return { assetType: 'protocol', protocolProperties: { type: use.algorithm.startsWith(TLS) ? 'tls' : 'other' } };
  }
  const algorithmProperties = {
    primitive: use.primitive,
    executionEnvironment: 'software-plain-ram',
    implementationPlatform: 'generic',
    cryptoFunctions: use.functions,
  };
  const size = use.parameters.keyBits ?? use.parameters.digestBits ?? use.parameters.parameterSet;
  if (size !== undefined) algorithmProperties.parameterSetIdentifier = String(size);
  const curve = use.parameters.curve ?? use.parameters.namedCurve;
  if (curve !== undefined) algorithmProperties.curve = String(curve);
  if (use.parameters.mode !== undefined) {
    const mode = String(use.parameters.mode).toLowerCase();
    algorithmProperties.mode = ['cbc', 'ecb', 'ccm', 'gcm', 'cfb', 'ofb', 'ctr'].includes(mode) ? mode : 'other';
    if (mode === 'gcm' || mode === 'ccm') algorithmProperties.primitive = 'ae';
  }
  return { assetType: 'algorithm', algorithmProperties };
}

/** The CycloneDX document for an inventory. */
export function buildCbom({ uses, apart, libraries, manifest }) {
  // The version of the package stands in package.json alone, so a release does not change this file.
  const rootRef = `pkg:npm/${manifest.name}`;
  const summary = summarize(uses);
  const components = uses.map((use) => ({
    type: 'cryptographic-asset',
    'bom-ref': refOf(use),
    name: use.algorithm,
    cryptoProperties: cryptoProperties(use),
    evidence: {
      occurrences: [{ location: use.file, line: use.line, offset: use.column, symbol: use.symbol, additionalContext: use.call }],
    },
    properties: [
      { name: 'hackmyagent:operation', value: use.operation },
      { name: 'hackmyagent:source', value: use.source },
      { name: 'hackmyagent:library', value: use.library },
      { name: 'hackmyagent:library-offers', value: use.offers },
      { name: 'hackmyagent:parameters', value: parametersText(use.parameters) },
      { name: 'hackmyagent:protects', value: use.protects },
      { name: 'hackmyagent:trusted-for', value: use.trusted },
      { name: 'hackmyagent:family', value: use.family },
      { name: 'hackmyagent:kind', value: use.kind },
      { name: 'hackmyagent:algorithm-named-in', value: use.namedIn },
      { name: 'hackmyagent:replaceable', value: use.replaceable },
      { name: 'hackmyagent:replacement', value: use.replace },
    ],
  }));
  const files = apart.map((entry) => ({
    type: 'file',
    'bom-ref': `apart:${entry.file}`,
    name: entry.file,
    properties: [
      { name: 'hackmyagent:listed-apart', value: entry.role },
      { name: 'hackmyagent:names', value: entry.names.join('; ') },
    ],
  }));
  const packages = libraries.map((library) => ({
    type: 'library',
    'bom-ref': `pkg:npm/${library.name}@${library.version}`,
    name: library.name,
    version: library.version,
    purl: `pkg:npm/${library.name.replace('@', '%40')}@${library.version}`,
    properties: [
      { name: 'hackmyagent:asked-for-by', value: library.askedBy.join(', ') },
      { name: 'hackmyagent:library-offers', value: library.offers },
    ],
  }));
  return {
    $schema: `http://cyclonedx.org/schema/bom-${SPEC_VERSION}.schema.json`,
    bomFormat: 'CycloneDX',
    specVersion: SPEC_VERSION,
    version: 1,
    metadata: {
      component: { type: 'application', 'bom-ref': rootRef, name: manifest.name, purl: rootRef },
      properties: [
        ...Object.entries(summary.families).map(([family, count]) => ({ name: `hackmyagent:count:${family}`, value: String(count) })),
        { name: 'hackmyagent:count:cannot be replaced without breaking old records', value: String(summary.noWayOut) },
        ...summary.longest.map((use) => ({ name: 'hackmyagent:trusted-longest', value: refOf(use) })),
      ],
    },
    components: [...components, ...packages, ...files],
    dependencies: [{ ref: rootRef, dependsOn: components.map((component) => component['bom-ref']) }],
  };
}

function cell(text) {
  return String(text).replace(/\|/g, '\\|').replace(/\s+/g, ' ');
}

/** The page for a reader, made from the same inventory as the CycloneDX document. */
export function buildTable({ uses, apart, libraries, integrity }) {
  const summary = summarize(uses);
  const count = (kind) => uses.filter((use) => use.kind === kind).length;
  const lines = [
    '# Cryptography inventory',
    '',
    '<!-- Generated by scripts/generate-cbom.mjs. Do not edit: run `node scripts/generate-cbom.mjs`. -->',
    '',
    'This page lists every place the code of HackMyAgent signs, verifies, encrypts, decrypts, hashes,',
    'derives a key, makes random bytes, reads a key, compares in constant time or opens a connection,',
    'through the platform modules or a dependency, and every line of its workflows and shell scripts',
    'that runs a digest or signing command. It is written by `node scripts/generate-cbom.mjs`, which',
    'reads the source and the lockfile, and `npm test` fails when the page or the list behind it is out',
    'of date. The same list, in CycloneDX form with cryptographic properties, is',
    '[`cbom.cdx.json`](../cbom.cdx.json) at the root of the repository.',
    '',
    'It covers the calls of this repository\'s own code. A connection opened inside a dependency, or by a',
    'program this code starts (npm, git), belongs to that dependency or program.',
    '',
    'The page states what this code calls. It makes no statement about the strength of an algorithm or',
    'about any standard or regulation.',
    '',
    '## Summary',
    '',
    `${uses.length} uses: ${count('classical only')} classical only, ${count('post-quantum')} post-quantum, ${count('hybrid')} hybrid,`,
    `${count(NOT_VERIFIED)} not verified, ${count(NO_CRYPTOGRAPHY)} with no cryptography.`,
    '',
    '| Family | Uses |',
    '| --- | --- |',
    ...Object.entries(summary.families).map(([family, n]) => `| ${family} | ${n} |`),
    '',
    `${summary.noWayOut} uses have one algorithm in the code and no name of it in the data they store or`,
    'send, so the algorithm cannot be replaced without breaking old records.',
    '',
    'The three uses that protect something for the longest, signatures before digests where the time is',
    'the same, then in the order of the table:',
    '',
    ...summary.longest.map((use, index) => `${index + 1}. \`${use.file}:${use.line}\`, ${use.algorithm}: ${use.protects} (${use.trusted}).`),
    '',
    '## How to read the table',
    '',
    '- **Where**: the file and line of the call, and the function, command or workflow step it sits in.',
    '- **Operation** and **Algorithm and parameters**: read from the call. A value in backticks is an',
    '  expression the code computes at run time. `algorithmFrom=the key` means the call names no',
    '  algorithm and the key decides it. A connection whose address is only known at run time is TLS for',
    '  an https address and unencrypted for an http one.',
    '- **Library**: what provides the algorithm. The version is the one `package-lock.json` resolves; for',
    '  Node.js it is the range `package.json` accepts.',
    '- **Protects**: what the result is used for.',
    '- **Trusted for**: how long what it protects has to stay trusted.',
    '- **Kind**: `classical only`, `post-quantum`, or `hybrid` when a classical and a post-quantum',
    '  algorithm are used together over the same data. `not verified` when the platform or an outside',
    '  service chooses the algorithm, as Node.js does for a TLS connection. `no cryptography` for a',
    '  connection the code makes without TLS, listed so that its protocol can be read here.',
    '- **Replaceable**: `yes` when the data the call produces names the algorithm, so a reader of old',
    '  data can tell which algorithm made it, or when nothing the call makes is read back later.',
    '  `no` when stored or sent data depends on the algorithm and does not name it. `not verified` when',
    '  the data is made by a service outside this repository. The reason is in the same cell.',
    '- **How it would be replaced**: the change that would put another algorithm in its place.',
    '',
    'Protects, Trusted for, Replaceable and How it would be replaced are recorded by hand in',
    '`scripts/crypto-uses.json`, one record for each function that holds a call, because they are facts',
    'about the data and not about the call. A call with no record shows `not recorded`, and `npm test`',
    'fails on it.',
    '',
    `## The ${uses.length} uses`,
    '',
    '| Where | Operation | Algorithm and parameters | Library | Protects | Trusted for | Kind | Replaceable | How it would be replaced |',
    '| --- | --- | --- | --- | --- | --- | --- | --- | --- |',
  ];
  for (const use of uses) {
    const parameters = parametersText(use.parameters);
    const cells = [
      `\`${use.file}:${use.line}\` in \`${use.symbol}\``,
      use.operation,
      `${use.algorithm}${parameters ? ` (${parameters})` : ''}; called as \`${use.call}\``,
      use.library,
      use.protects,
      use.trusted,
      use.kind,
      use.replaceable === NOT_RECORDED ? NOT_RECORDED : `${use.replaceable}: ${use.namedIn}`,
      use.replace,
    ];
    lines.push(`| ${cells.map(cell).join(' | ')} |`);
  }
  lines.push(
    '',
    '## Libraries',
    '',
    'The packages of `package-lock.json` that do cryptography for this code. The last column is read from',
    'the files of that version. For Node.js, which no lockfile holds, what it offers beyond the classical',
    'algorithms is not verified here.' + (integrity.length > 0 ? ` The lockfile names a digest for each package it fetches: ${integrity.join(', ')}.` : ''),
    '',
    '| Package | Version | Asked for by | Post-quantum or hybrid |',
    '| --- | --- | --- | --- |',
    ...libraries.map((library) => `| ${[library.name, library.version, library.askedBy.join(', '), library.offers].map(cell).join(' | ')} |`),
    '',
    '## Listed apart',
    '',
    'These files name or call cryptography and are not uses of the program. They are listed by file, with',
    'no line, and a file that is added, removed or names something else fails `npm test` as a use does.',
  );
  const sections = [
    [NAMED_NOT_USED, '### Detection rules and messages',
      'A pattern or a text of the program that names an algorithm, a key format, or an API key or token of',
      "another party: a rule that looks for somebody else's key or token, a finding's text, a command it",
      'prints, a header it sends, or a label. A key or token has the name the registry of credential shapes',
      'in `src/types/credential-format.ts` gives it, and is read by the pieces of text that registry marks',
      'a rule for it with; a rule that looks for a secret by a word (password, secret, token, API key) is',
      'named as such.'],
    [TEST_CODE, '### Test code and fixtures', 'Tests, what tests read, and servers that stand in during tests, with what they call.', null],
    [VENDORED, '### Vendored files', 'Files copied from another repository, with what they name.', null],
  ];
  for (const [role, title, ...text] of sections) {
    const entries = apart.filter((entry) => entry.role === role);
    lines.push('', title, '', ...text.filter(Boolean), '', `${entries.length} files.`, '');
    if (entries.length === 0) continue;
    lines.push('| File | Names |', '| --- | --- |');
    for (const entry of entries) lines.push(`| \`${cell(entry.file)}\` | ${cell(entry.names.join('; '))} |`);
  }
  lines.push('');
  return lines.join('\n');
}

/** The bytes of both files for the tree under `root`. */
export function generate(root = REPO_ROOT) {
  const found = inventory(root);
  return {
    ...found,
    files: {
      [CBOM_PATH]: `${JSON.stringify(buildCbom(found), null, 2)}\n`,
      [TABLE_PATH]: buildTable(found),
    },
  };
}

/** What a committed document lists, by place: `file:line:column` for a use, the file for one listed apart. */
function listedIn(text) {
  const listed = new Map();
  for (const component of JSON.parse(text).components) {
    const at = component.evidence?.occurrences?.[0];
    const place = at ? `${at.location}:${at.line}:${at.offset}` : component['bom-ref'];
    listed.set(place, JSON.stringify(component));
  }
  return listed;
}

/** One line for each difference between the committed document and the one the source gives now. */
function differences(committed, { uses, apart, files }) {
  const now = listedIn(files[CBOM_PATH]);
  let before = new Map();
  try {
    before = listedIn(committed);
  } catch {
    // A missing or unreadable file lists nothing; every use is then reported.
  }
  const out = [];
  for (const use of uses) {
    const place = `${use.file}:${use.line}:${use.column}`;
    if (!before.has(place)) out.push(`not in the inventory: ${use.file}:${use.line} ${use.operation}, ${use.algorithm} (${use.call})`);
    else if (before.get(place) !== now.get(place)) out.push(`listed with other facts: ${use.file}:${use.line} ${use.operation}, ${use.algorithm} (${use.call})`);
  }
  for (const entry of apart) {
    const place = `apart:${entry.file}`;
    if (before.get(place) === now.get(place)) continue;
    const names = entry.names.map((name) => `${name} at line ${entry.lines[name].join(', ')}`).join('; ');
    out.push(`${before.has(place) ? 'listed apart with other names' : 'not in the inventory, to list apart'}: ${entry.file} (${names})`);
  }
  for (const place of before.keys()) if (!now.has(place)) out.push(`no longer in the source: ${place}`);
  return out;
}

function main(argv) {
  const rootFlag = argv.indexOf('--root');
  const root = rootFlag >= 0 ? path.resolve(argv[rootFlag + 1] ?? '') : REPO_ROOT;
  const generated = generate(root);
  const { uses, stale, files } = generated;
  if (argv.includes('--json')) {
    process.stdout.write(`${JSON.stringify(uses, null, 2)}\n`);
    return 0;
  }
  if (stale.length > 0) {
    process.stderr.write(
      `${USES_PATH} holds records that match no cryptographic use in the source:\n` +
        stale.map((entry) => `  ${entry}\n`).join('') +
        'Remove each, or rename it to the function that now holds the call.\n',
    );
    return 2;
  }
  if (argv.includes('--check')) {
    const committed = (name) => (fs.existsSync(path.join(root, name)) ? fs.readFileSync(path.join(root, name), 'utf8') : null);
    const outdated = Object.entries(files).filter(([name, expected]) => committed(name) !== expected);
    if (outdated.length === 0) return 0;
    for (const [name] of outdated) process.stderr.write(`${name} is ${committed(name) === null ? 'missing' : 'out of date'}.\n`);
    for (const line of differences(committed(CBOM_PATH), generated)) process.stderr.write(`  ${line}\n`);
    process.stderr.write(`Run: ${REGENERATE_COMMAND}\n`);
    return 1;
  }
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), content);
  }
  process.stdout.write(`Wrote ${CBOM_PATH} and ${TABLE_PATH}: ${uses.length} cryptographic uses.\n`);
  for (const use of uses.filter((entry) => entry.protects === NOT_RECORDED)) {
    process.stdout.write(`  no record in ${USES_PATH}: "${use.file}" -> "${use.key}" (line ${use.line})\n`);
  }
  return 0;
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
