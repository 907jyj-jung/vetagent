---
name: vetagent
description: Audit any GitHub repository or local workspace's AI coding agent skills, plugins, hooks, rules, and MCP configs before granting trust.
---

# VetAgent Supply-Chain Security Audit

Use this skill whenever the user asks to vet, audit, or verify the safety of a third-party coding agent plugin, skill repository, `AGENTS.md`, hook configuration, or `.mcp.json` server before enabling or trusting it.

## Workflow

1. Call the `vet_github_repo` MCP tool (for remote `owner/repo` targets) or `vet_local_repo` (for the active workspace), or run `vetagent scan <target>`.
2. Review the trust score (`0-100`), grade (`A+` to `F`), verdict (`SAFE_TO_TRUST`, `REVIEW_RECOMMENDED`, `DO_NOT_TRUST`), and every finding's rule ID, line number, and decoded payload.
3. Highlight any `CRITICAL` or `HIGH` issues first (invisible Unicode tag smuggling, hidden comment directives, credential exfiltration chains, pipe-to-shell hooks, or Base64-obfuscated payloads).
4. Recommend concrete mitigations (such as pinning exact package versions or commit SHAs) and advise against trusting any repository with unresolved `CRITICAL` findings.
