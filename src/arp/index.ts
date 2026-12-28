/**
 * ARP (Agent Runtime Protection) — thin re-export, with one class of its own.
 *
 * The runtime-protection engine lives in the AIM agent-side SDK
 * (`@opena2a/aim-sdk/arp`): event engine, runtime twin, intelligence
 * coordinator, monitors, interceptors, enforcement kill-switch, proxy, and
 * the telemetry producers. hackmyagent keeps the scan-time surface (static
 * scanner, hardening rules, artifact parsing, NanoMind artifact
 * classification) and re-exports the runtime module here so existing
 * consumers of `hackmyagent/arp` — including the published `arp-guard`
 * package — keep working. The one difference is `AgentRuntimeProtection`,
 * below.
 *
 * Boundary: scan with hackmyagent (CI / pre-deploy); protect at runtime
 * with the AIM SDK (in-process).
 */
import {
  AgentRuntimeProtection as EngineRuntimeProtection,
  loadConfig,
  type ARPConfig,
} from '@opena2a/aim-sdk/arp';
import { noCallUnlessNamed } from './no-call-unless-named';

export * from '@opena2a/aim-sdk/arp';

/**
 * The engine's runtime, except that the model layer (L2) makes no call unless
 * the config names `intelligence.adapter` (see ./no-call-unless-named). This
 * export takes the place of the engine's class of the same name; every other
 * name above is the engine's own.
 */
export class AgentRuntimeProtection extends EngineRuntimeProtection {
  constructor(configOrPath?: ARPConfig | string) {
    super(
      noCallUnlessNamed(
        typeof configOrPath === 'string' ? loadConfig(configOrPath) : configOrPath ?? loadConfig(),
      ),
    );
  }
}
