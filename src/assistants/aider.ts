import { UNVERIFIED, type Assistant } from './types';

export const AIDER_CONFIG_FILE = '.aider.conf.yml';
export const AIDER_IGNORE_FILE = '.aiderignore';

export const AIDER: Assistant = {
  id: 'aider',
  name: 'Aider',
  processPatterns: [/\baider\b/],
  instructionFiles: [],
  projectMcpConfigs: [],
  homeMcpConfigs: [],
  settingsFiles: [AIDER_CONFIG_FILE, AIDER_IGNORE_FILE],
  source: UNVERIFIED,
};
