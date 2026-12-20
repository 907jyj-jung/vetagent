# AGENTS.md — Machine-Readable Guide for vetagent

- **Project:** `vetagent` v1.0.0 — Zero-dependency supply-chain security scanner & trust auditor for AI coding agents (Grok Build, Claude Code, Codex, Cursor, MCP).
- **Live Browser App:** https://907jyj-jung.github.io/vetagent/
- **Build & Verify:** `npm ci && npm run typecheck && npm test && npm run build`
- **Architecture:** Isomorphic zero-dep ESM core (`src/scanner.ts`, `src/rules.ts`, `src/github-fetcher.ts`, `src/sarif.ts`, `src/llm-auditor.ts`) compiled to both Node (`dist/`) and Browser (`docs/engine/`), plus native Grok Build plugin bundle (`.grok-plugin/`, `plugins/vetagent/`).
- **Self-Audit Rule:** Any change to `.grok-plugin/`, `plugins/`, or `AGENTS.md` MUST maintain `100/100 (Grade A+)` under `node dist/cli.js scan .`.
