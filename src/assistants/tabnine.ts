import { UNVERIFIED, type Assistant } from './types';

/** Known to `detect` by its process only. */
export const TABNINE: Assistant = {
  id: 'tabnine',
  name: 'Tabnine',
  processPatterns: [/\btabnine\b/i],
  instructionFiles: [],
  projectMcpConfigs: [],
  homeMcpConfigs: [],
  settingsFiles: [],
  source: UNVERIFIED,
};
