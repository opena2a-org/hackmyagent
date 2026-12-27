import { UNVERIFIED, type Assistant } from './types';

/** Known to `detect` by its process only. */
export const AMAZON_Q: Assistant = {
  id: 'amazon-q',
  name: 'Amazon Q',
  processPatterns: [/\bamazon-q\b/i, /\bq-developer\b/i],
  instructionFiles: [],
  projectMcpConfigs: [],
  homeMcpConfigs: [],
  settingsFiles: [],
  source: UNVERIFIED,
};
