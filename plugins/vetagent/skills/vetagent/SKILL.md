---
name: vetagent
description: Audit any GitHub repository, local workspace, or xai-org/plugin-marketplace PR across 14 supply-chain security rules and 7 CONTRIBUTING.md compliance gates before granting trust.
---

# VetAgent Supply-Chain Security & Marketplace PR Audit

Use this skill whenever the user asks to vet, audit, or verify the safety of a third-party coding agent plugin, skill repository, `AGENTS.md`, hook configuration, `package.json` lifecycle script, `.mcp.json` server, or `xai-org/plugin-marketplace` pull request before enabling or merging it.

## Workflow

1. For `xai-org/plugin-marketplace` pull requests, call `vet_marketplace_pr` (or run `vetagent marketplace-pr <pr-number>`) to evaluate all 7 `CONTRIBUTING.md` review gates (`G1`–`G7`).
2. For remote `owner/repo` targets or the active workspace, call `vet_github_repo` or `vet_local_repo` (or run `vetagent scan <target>`).
3. Review the trust score (`0-100`), grade (`A+` to `F`), verdict (`SAFE_TO_TRUST`, `REVIEW_RECOMMENDED`, `DO_NOT_TRUST`), and every finding's rule ID (`VET-001`–`VET-014`), line number, and decoded payload.
4. Highlight any `CRITICAL` or `HIGH` issues first (invisible Unicode/emoji smuggling, prompt-injection directives, `package.json` `postinstall` RCE, typosquatted packages, raw shell-exec MCP servers, credential exfiltration chains, or obfuscated bundles) and recommend concrete mitigations.
