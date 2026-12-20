# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `2.1.x` (latest `main`) | ✅ |
| `< 2.1.0` | ❌ (please upgrade to `2.1.x`) |

## Reporting Scope

We welcome private vulnerability and detection-bypass reports covering:

- **In Scope:**
  - Deterministic detection bypasses in the Shell AST evaluator (`VET-011`), JS/TS/Python constant folder & intra-procedural taint engine (`VET-012`), or multi-layer Unicode/encoding deobfuscator (`VET-001`, `VET-005`).
  - Parser crashes, ReDoS (regular-expression denial of service), or resource exhaustion on malformed/adversarial inputs.
  - Cross-Site Scripting (XSS), DOM injection, or secret leakage in the live browser application (`docs/index.html`).
  - Bypass or command-injection flaws in the Grok Build `SessionStart` / `PreToolUse` hook runner (`src/hook-runner.ts`) or MCP server (`src/mcp-server.ts`).
  - SARIF 2.1.0 output injection or API key / GitHub token handling issues.
- **Out of Scope (Documented Limitations — see [`THREAT_MODEL.md`](THREAT_MODEL.md)):**
  - Pure natural-language social engineering without hidden Unicode, obfuscation, or dangerous commands (addressed optionally by Stage-2 LLM review).
  - Inter-procedural / cross-module dataflow or compiled binary payloads outside static script surfaces.
  - Attacks against the upstream GitHub REST API or third-party LLM provider infrastructure.

## How to Report a Vulnerability

Please **do not** disclose undisclosed vulnerabilities or high-impact detection bypasses in public GitHub Issues.

Report privately via **GitHub Security Advisories**:
- **[Open a Private Security Advisory on `907jyj-jung/vetagent`](https://github.com/907jyj-jung/vetagent/security/advisories/new)**

Please include:
1. A concise description of the bypass or vulnerability and its security impact.
2. Minimal reproduction payload (file path + content or CLI invocation).
3. Expected vs. actual `vetagent` output.

We aim to acknowledge reports within 48 hours and release a verified fix along with a regression test case in `src/redteam-bench.ts` / `test/vetagent.test.ts`.
