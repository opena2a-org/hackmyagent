import { UNVERIFIED, type Assistant, type AssistantMcpConfig } from './types';

export const VSCODE_PROJECT_MCP_FILE = '.vscode/mcp.json';

// `servers` is the key this repository's own reader of the file, VSCODE-002,
// has always walked (HMA-71).
const PROJECT_MCP: AssistantMcpConfig = { path: VSCODE_PROJECT_MCP_FILE, key: 'servers', format: 'json', source: UNVERIFIED };

export const VSCODE: Assistant = {
  id: 'vscode',
  name: 'VS Code',
  processPatterns: [],
  instructionFiles: [],
  projectMcpConfigs: [PROJECT_MCP],
  homeMcpConfigs: [],
  settingsFiles: [],
  initMcpTarget: PROJECT_MCP,
  source: UNVERIFIED,
};
