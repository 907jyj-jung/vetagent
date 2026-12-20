# Changelog

All notable changes to `vetagent` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [2.1.0] - 2026-12-20

### Added
- **Project Policy Config (`.vetagentrc.json`):** Support for repository-level `ignoreRules` and `ignorePaths` configuration (`IgnoreConfig`), plus explicit `NO_SURFACES_FOUND` (`N/A`) verdict when no agent surfaces exist.
- **Inline Suppressions (`vetagent-ignore`):** Line-level suppression comments (requiring explicit rule IDs such as `vetagent-ignore VET-008` or `vetagent-ignore-next-line VET-008`) for documenting audited false positives in first-party repositories.
- **CLI Version & Exit Code Contract:** Added `--version` / `-v` flag and standardized exit codes (`0` = pass, `1` = findings exceeded `--fail-on` threshold, `2` = invalid CLI usage or `PreToolUse` deny, `3` = runtime/network/I/O error).
- **Expanded 35-Case Adversarial Evasion Regression Suite:** Expanded the reproducible evasion and benign false-positive regression suite (`vetagent redteam`) from 25 to 35 cases (25 attacks + 10 benign traps; `18/18` unit tests passing; naive regex baseline: 40% recall / 30% FPR / 52.6% F1 vs `vetagent` 100% recall / 0% FPR / 100% F1 on this internal suite).
- **Hardened Deobfuscation Limits:** Expanded recursive Base64 unwrapping in `src/deobfuscate.ts` to up to **8 rounds** and a **50-blob** cap per file (standard, URL-safe, and unpadded Base64).
- **Engineering & Security Documentation:** Added [`ARCHITECTURE.md`](ARCHITECTURE.md), [`THREAT_MODEL.md`](THREAT_MODEL.md), and `CHANGELOG.md`.

### Changed
- **Honest Regression Framing:** Reframed `vetagent redteam` documentation accurately as an *Adversarial Evasion Regression Suite* rather than an unbiased external benchmark.
- **Empirical Audit Reconciliation:** Reconciled the live public repository audit table across `README.md` and `docs/index.html` so all 22 empirically scanned repositories (including `907jyj-jung/binoracle`) match cleanly.
- **Security Policy:** Updated [`SECURITY.md`](SECURITY.md) to reflect `2.1.x` support and explicit in-scope/out-of-scope reporting boundaries.

---

## [2.0.0] - 2026-12-20

### Added
- **Shell AST Symbolic Evaluator (`src/shell-ast.ts` — `VET-011`):** Lexer, quote/backslash unwrapper (`c""url`, `b'a'sh`, `\c\u\r\l`), `${IFS}` whitespace normalizer, `$(printf '\x..')` hex decoder, and symbolic variable evaluator (`$A$B`) with recursive re-scanning of reconstructed effective commands.
- **JS/TS/Python Dataflow Taint Analyzer (`src/script-taint.ts` — `VET-012`):** Multi-pass constant folder (`String.fromCharCode`, Python `chr()`, `atob`/`Buffer.from`, array `.join("")`, string concatenation) and intra-procedural taint tracker from sensitive sources (`process.env`, `os.environ`, `.env`/`~/.ssh`/`~/.grok`/`~/.claude`) to outbound network and dynamic execution sinks.
- **Multi-Layer Steganography & Deobfuscator (`src/deobfuscate.ts`):** Added Variation-Selector Emoji Smuggling (`U+FE00–FE0F` / `U+E0100–E01EF`), double/triple-nested Base64 unwrapping, `\x..` hex escapes, `xxd -r -p` hex blobs, URL percent-encoding, and char-code decoding.
- **25-Case Adversarial Evasion Suite (`src/redteam-bench.ts`):** Initial 15-attack + 10-benign head-to-head CLI and in-browser regression suite (`vetagent redteam`).
- **Zero-Build Standalone Grok Build Plugin:** Committed zero-dependency ESM runtime under `plugins/vetagent/runtime/` resolved via `${GROK_PLUGIN_ROOT}/runtime/cli.js` (zero `npm install` or build step on install) plus `PreToolUse` command guard hook.

---

## [1.1.0] - 2026-12-20

### Added
- **Unicode Sanitizer CLI (`vetagent sanitize <file> [--write]`):** Strips invisible Unicode Tag-Block and BiDi override characters and reports decoded hidden payloads.
- **3-Tab Live Browser App:** Upgraded `docs/index.html` with GitHub repo scanning, attack playground, and client-side Unicode sanitizer tabs.
- **Exact JSON Line Numbers:** Precise line-number mapping for `.mcp.json` and `marketplace.json` manifest findings.

### Changed
- **Zero-FP Precision Calibration:** Hardened agent surface classification (`src/rules.ts`) to exclude test suites, fixtures, build outputs, and non-config MCP source trees; calibrated RFC-5737/loopback exclusions and proximity-aware `VET-003` checks for zero false-alarm `DO_NOT_TRUST` verdicts across audited public repos.

---

## [1.0.0] - 2026-12-20

### Added
- Initial release of `vetagent` — zero-dependency isomorphic TypeScript supply-chain security scanner for AI coding agents (**Grok Build, Claude Code, Codex, Cursor, and MCP**).
- 10 OWASP LLM Top 10 / CWE-mapped rules (`VET-001`–`VET-010`), including Unicode Tag-Block (`U+E0000–E007F`) decoding and recursive Base64 re-scanning.
- 1-API-call GitHub Git Trees + `raw.githubusercontent.com` CORS-ready fetcher (`src/github-fetcher.ts`) powering both `vetagent scan owner/repo` and the live client-side browser app (`docs/index.html`).
- OASIS SARIF 2.1.0 exporter (`src/sarif.ts`), optional Stage-2 LLM semantic auditor (`src/llm-auditor.ts`), 3-tool stdio MCP server (`src/mcp-server.ts`), and native Grok Build plugin marketplace bundle (`.grok-plugin/`, `plugins/vetagent/`).
