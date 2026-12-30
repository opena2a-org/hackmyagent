import { UNVERIFIED, type Assistant } from './types';

/** Known to `detect` by its process only. */
export const SUPERMAVEN: Assistant = {
  id: 'supermaven',
  name: 'Supermaven',
  processPatterns: [/\bsupermaven\b/i],
  instructionFiles: [],
  projectMcpConfigs: [],
  homeMcpConfigs: [],
  settingsFiles: [],
  source: UNVERIFIED,
};
