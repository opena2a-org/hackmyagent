import type { ARPConfig } from '@opena2a/aim-sdk/arp';

/**
 * Allows the model layer (L2) no call unless the config names where it runs.
 *
 * With no `intelligence.adapter`, or with `agent-proxy`, the engine picks the
 * destination from whichever model key the environment holds. A key exported for
 * other work is not a choice to send event text to that provider, so for such a
 * config this returns a copy whose hourly call limit is 0. The runtime twin, L0
 * and L1 do not read that limit. An empty `adapter` counts as absent, as it
 * does in the engine.
 *
 * A config that names an adapter is returned as it is, the same object, so a
 * caller can tell whether anything was changed.
 */
export function noCallUnlessNamed(config: ARPConfig): ARPConfig {
  const adapter = config.intelligence?.adapter;
  if (adapter && adapter !== 'agent-proxy') return config;
  return { ...config, intelligence: { ...config.intelligence, maxCallsPerHour: 0 } };
}
