import { UNVERIFIED, type Assistant } from './types';

/** Known to `detect` by its process only. */
export const SOURCEGRAPH_CODY: Assistant = {
  id: 'sourcegraph-cody',
  name: 'Sourcegraph Cody',
  processPatterns: [/\bcody\b/i, /sourcegraph.*cody/i],
  instructionFiles: [],
  projectMcpConfigs: [],
  homeMcpConfigs: [],
  settingsFiles: [],
  source: UNVERIFIED,
};
