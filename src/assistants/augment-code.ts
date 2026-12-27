import { UNVERIFIED, type Assistant } from './types';

/** Known to `detect` by its process only. */
export const AUGMENT_CODE: Assistant = {
  id: 'augment-code',
  name: 'Augment Code',
  processPatterns: [/\baugment\b/i],
  instructionFiles: [],
  projectMcpConfigs: [],
  homeMcpConfigs: [],
  settingsFiles: [],
  source: UNVERIFIED,
};
