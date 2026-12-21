# VetAgent Grok Build & Claude Code Plugin (`v3.0.0`)

Zero-dependency supply-chain security auditor, `xai-org/plugin-marketplace` 7-Gate PR compliance engine, and workspace trust guard for AI coding agents.

## Components Shipped

- **MCP Server (`vetagent`, `stdio`):**
  - `vet_github_repo` — Audit any public or private GitHub repository's agent skills, hooks, plugins, rules, `package.json` lifecycle scripts, and MCP configs.
  - `vet_local_repo` — Audit a local workspace directory (supports SARIF 2.1.0 output).
  - `vet_file_content` — Audit an inline `SKILL.md`, `hooks.json`, `.mcp.json`, or `package.json` snippet.
  - `vet_marketplace_pr` — Audit any `xai-org/plugin-marketplace` pull request across all 7 `CONTRIBUTING.md` review gates.
- **Lifecycle Hooks (`hooks/hooks.json`):**
  - `SessionStart` — Audits active workspace agent surfaces on startup and warns on `CRITICAL`/`HIGH` supply-chain risks.
  - `PreToolUse` (scoped strictly to `Bash|Shell|shell|bash|execute_command|run_command|terminal|sh|exec`) — Blocks obfuscated pipe-to-shell RCE and approval-bypass commands before execution.
- **Skill (`skills/vetagent/SKILL.md`):**
  - Guided workflow for auditing third-party skills, MCP servers, and marketplace PRs before running `--trust`.

## Declared Network Endpoints & Credentials

- **Local Workspace & Hook Execution (`SessionStart` / `PreToolUse` / `vet_local_repo` / `vet_file_content`):** **Zero network calls** and **zero telemetry**. Runs 100% offline in Node.js (`>=20.0.0`).
- **Remote GitHub Auditing (`vet_github_repo` / `vet_marketplace_pr`):** Calls `https://api.github.com` and `https://raw.githubusercontent.com` **only** when explicitly invoked on a remote GitHub repository or pull request. Optional `GITHUB_TOKEN` (read-only) raises GitHub's rate limit from 60 to 5,000 requests/hour.

## License

MIT
