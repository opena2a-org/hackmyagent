import { UNVERIFIED, type Assistant } from './types';

export const WINDSURF_INSTRUCTION_FILE = '.windsurfrules';
export const WINDSURF_CONFIG_FILE = '.windsurf/config.json';
export const WINDSURF_HOME_MCP_FILE = '.config/windsurf/mcp.json';

export const WINDSURF: Assistant = {
  id: 'windsurf',
  name: 'Windsurf',
  processPatterns: [/Windsurf\.app/i, /windsurf-agent/i],
  instructionFiles: [WINDSURF_INSTRUCTION_FILE],
  projectMcpConfigs: [],
  homeMcpConfigs: [
    { path: WINDSURF_HOME_MCP_FILE, key: 'mcpServers', format: 'json', label: 'Windsurf (global)', source: UNVERIFIED },
  ],
  settingsFiles: [WINDSURF_CONFIG_FILE],
  source: UNVERIFIED,
};
