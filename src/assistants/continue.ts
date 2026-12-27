import { UNVERIFIED, type Assistant } from './types';

export const CONTINUE_CONFIG_FILE = '.continue/config.json';
/** Recorded as a settings file: no source says how the assistant reads it, and
 *  only `detect` has ever looked for it. */
export const CONTINUE_RULES_FILE = '.continuerules';

export const CONTINUE: Assistant = {
  id: 'continue',
  name: 'Continue',
  processPatterns: [/continue-server/i, /\bcontinue\.dev\b/i],
  instructionFiles: [],
  projectMcpConfigs: [],
  homeMcpConfigs: [],
  settingsFiles: [CONTINUE_CONFIG_FILE, CONTINUE_RULES_FILE],
  source: UNVERIFIED,
};
