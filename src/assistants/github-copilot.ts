import { UNVERIFIED, type Assistant } from './types';

export const COPILOT_INSTRUCTION_FILE = '.github/copilot-instructions.md';
export const COPILOT_SETTINGS_PATH = '.copilot';

export const GITHUB_COPILOT: Assistant = {
  id: 'github-copilot',
  name: 'GitHub Copilot',
  processPatterns: [/\bcopilot\b/i],
  instructionFiles: [COPILOT_INSTRUCTION_FILE],
  projectMcpConfigs: [],
  homeMcpConfigs: [],
  settingsFiles: [COPILOT_SETTINGS_PATH],
  source: UNVERIFIED,
};
