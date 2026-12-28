# Plugin API

Build custom security plugins for HackMyAgent. Every plugin implements the `OpenA2APlugin` interface: `scan()` to find issues, `fix()` to remediate them, and optionally `monitor()` for continuous protection.

## Quick Start

```typescript
import { registerPlugin, type OpenA2APlugin, type Finding, type Remediation } from 'hackmyagent';

const myPlugin: OpenA2APlugin = {
  metadata: {
    packageName: 'my-security-plugin',
    displayName: 'My Security Plugin',
    description: 'Checks for custom security patterns',
    version: '1.0.0',
    findings: ['CUSTOM-001', 'CUSTOM-002'],
    scoreImprovement: 10,
  },

  async init() {},

  async scan(agentDir: string): Promise<Finding[]> {
    // Your detection logic here
    return [{
      id: 'CUSTOM-001',
      title: 'Custom issue found',
      description: 'Description of the issue',
      severity: 'high',
      filePath: 'config.json',
      autoFixable: true,
    }];
  },

  async fix(agentDir: string, options?: { dryRun?: boolean }): Promise<Remediation[]> {
    // Your remediation logic here
    return [{
      findingId: 'CUSTOM-001',
      description: 'Fixed the issue',
      filesModified: ['config.json'],
      rollbackAvailable: true,
    }];
  },

  async status() {
    return { name: 'my-security-plugin', version: '1.0.0', active: true, findingsCount: 0 };
  },
};

registerPlugin(myPlugin);
```

## Plugin Interface

```typescript
interface OpenA2APlugin {
  readonly metadata: PluginMetadata;
  init(options?: PluginInitOptions): Promise<void>;
  scan(agentDir: string): Promise<Finding[]>;
  fix(agentDir: string, options?: FixOptions): Promise<Remediation[]>;
  status(): Promise<PluginStatus>;
  monitor?(): Promise<void>;   // Optional: continuous monitoring
  stop?(): Promise<void>;      // Optional: stop monitoring
  uninstall?(agentDir: string): Promise<void>;  // Optional: clean removal
}
```

## Types

### Finding

```typescript
interface Finding {
  id: string;           // Unique ID (e.g., "CUSTOM-001")
  title: string;        // Human-readable title
  description: string;  // Detailed description
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  filePath?: string;    // File where the issue was found
  line?: number;        // Line number
  oasbControl?: string; // OASB control ID (e.g., "1.1")
  autoFixable: boolean; // Whether fix() can remediate this
}
```

### Remediation

```typescript
interface Remediation {
  findingId: string;        // Which finding was fixed
  description: string;      // What was done
  filesModified: string[];  // Files changed
  rollbackAvailable: boolean;
}
```

### PluginMetadata

```typescript
interface PluginMetadata {
  packageName: string;     // npm package name
  displayName: string;     // Human-readable name
  description: string;     // Short description
  version: string;
  findings: string[];      // Finding IDs this plugin addresses
  scoreImprovement: number; // Score boost when all findings are fixed
}
```

### PluginInitOptions

```typescript
interface PluginInitOptions {
  aimCore?: AIMCore;                  // Optional: AIM identity integration
  store?: ProjectStore;               // The project's user store (see below)
  config?: Record<string, unknown>;   // Plugin-specific config
}
```

### ProjectStore

Private material a plugin writes on a project's behalf (a signing identity,
a key) never lives inside the project. `fix-all` resolves one `ProjectStore`
per run at `$OPENA2A_HOME/projects/<key>/` (default root `~/.opena2a`; `key`
is `sha256(realpath(project))[:16]`) and hands it to every plugin through
`PluginInitOptions.store`. A plugin reads paths from it (`store.aimDir`,
`store.identityPath`, `store.dirFor(name)`) and never derives them from
`agentDir`. Callers that predate the field may omit it; a plugin then resolves
the store itself with `resolveProjectStore(agentDir)`, exported from
`hackmyagent`. Everything a plugin does write under `<project>/.opena2a/` is
public material that is correct to commit: today `signcrypt/signatures.json`
and `skillguard/pins.json`.

## Registry Functions

```typescript
import { registerPlugin, getPlugin, listPlugins } from 'hackmyagent';

registerPlugin(myPlugin);           // Register a plugin
const plugin = getPlugin('my-plugin'); // Get by package name
const all = listPlugins();           // List all registered plugins
```

## Built-in Plugins

HackMyAgent ships with 4 built-in plugins:

| Plugin | Factory | What it does |
|--------|---------|-------------|
| Credential Protection | `createCredVaultPlugin()` | Scan for hardcoded secrets, replace with env var references |
| AI Visibility Protection | `createSecretlessPlugin()` | Block .env from AI tools, encrypt MCP server keys |
| File Signing | `createSigncryptPlugin()` | Sign skill and heartbeat files with Ed25519; with an identity, write a missing `installed_hash` into each skill |
| Skill Safety Scanner | `createSkillguardPlugin()` | Detect dangerous patterns (RCE, exfiltration, reverse shells) and pin hashes |

```typescript
import {
  createCredVaultPlugin,
  createSecretlessPlugin,
  createSigncryptPlugin,
  createSkillguardPlugin,
} from 'hackmyagent';

const credProtection = createCredVaultPlugin();
const aiVisibility = createSecretlessPlugin();   // requires secretless-ai at runtime
const fileSigning = createSigncryptPlugin();
const skillSafety = createSkillguardPlugin();
```

## AIM Integration

When `aimCore` is provided in `PluginInitOptions`, plugins gain:
- Identity-aware audit logging (who fixed what)
- Capability policy checks (what the plugin is allowed to do)
- Trust score contributions

```typescript
import { AIMCore } from '@opena2a/aim-core';

const aim = new AIMCore({ agentName: 'my-agent' });

await myPlugin.init({ aimCore: aim });
const findings = await myPlugin.scan('/path/to/agent');
```

### Capability policy

Each built-in plugin asks the AIM policy for the `file:write` capability
before its fix step, dry runs included. The policy is `policy.yaml` in the
aim-core data directory (`aim.getDataDir()`; for `fix-all --with-aim` that is
the `aim/` directory of the project's store). Rules match in order and the
first match wins; `plugins` limits a rule to the named plugins: `credvault`,
`secretless`, `signcrypt`, `skillguard`.

```yaml
version: "1"
defaultAction: allow
rules:
  - capability: file:write
    action: deny
    plugins: [credvault]
```

With this policy, Credential Protection still scans and reports, but its fix
step returns no remediations and writes a `fix.denied` event to the audit log.
The other three plugins fix as before. Without a `policy.yaml`, nothing is
restricted.

A custom plugin runs the same check with `fixAllowedByPolicy`:

```typescript
import { fixAllowedByPolicy } from 'hackmyagent';

async fix(agentDir: string): Promise<Remediation[]> {
  if (!fixAllowedByPolicy(this.aimCore, 'my-plugin', agentDir)) return [];
  // ...apply fixes
}
```
