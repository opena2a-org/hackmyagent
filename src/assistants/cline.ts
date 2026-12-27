import { UNVERIFIED, type Assistant } from './types';

/** A file, or a folder of rule files. */
export const CLINE_INSTRUCTION_FILE = '.clinerules';
export const CLINE_HOME_MCP_FILE = '.vscode/globalStorage/saoudrizwan.claude-dev/mcp_servers.json';

export const CLINE: Assistant = {
  id: 'cline',
  name: 'Cline',
  processPatterns: [/\bcline\b/],
  instructionFiles: [CLINE_INSTRUCTION_FILE],
  projectMcpConfigs: [],
  homeMcpConfigs: [
    { path: CLINE_HOME_MCP_FILE, key: 'mcpServers', format: 'json', label: 'Cline (global)', source: UNVERIFIED },
  ],
  settingsFiles: [],
  source: UNVERIFIED,
};
