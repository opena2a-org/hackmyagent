import { CLAUDE_PROJECT_MCP_FILE } from '../assistants';

/**
 * #637 — the root-level MCP configuration files the deterministic MCP checks
 * read, in probe order. `mcp.json` is the historical subject; `.mcp.json` is
 * the project-scope file Claude Code reads. Before this constant the checks
 * read `mcp.json` alone, so a tree whose servers lived in `.mcp.json` scored
 * HIGHER than the same servers in `mcp.json`: every MCP-scoped OASB-1
 * control read not-applicable while the servers were live.
 *
 * Every root read site and every list that names the root config consumes
 * THIS constant — scanner.ts, src/plugins/credvault.ts and
 * src/nanomind-core/scanner-bridge.ts, pinned both ways by
 * __tests__/hardening/root-mcp-config-files-contract.test.ts — so a second
 * spelling cannot split the scan's scope again. The semantic collector's
 * `mcp_config` globs (src/semantic/structural/index.ts) carry the same pair.
 * Other locations are other subjects: `.cursor/mcp.json` and
 * `.vscode/mcp.json` have their own checks, `.well-known/mcp.json` is agent
 * discovery, and `~/.claude.json` is user scope, outside a repository scan.
 */
export const ROOT_MCP_CONFIG_FILES = ['mcp.json', CLAUDE_PROJECT_MCP_FILE] as const;
