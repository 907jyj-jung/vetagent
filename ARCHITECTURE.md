# Architecture — `vetagent`

`vetagent` is built around a **single zero-dependency isomorphic TypeScript core** (`"dependencies": {}`) that compiles cleanly into three execution targets without bundlers or runtime polyfills:

| Target | TSConfig | Output Directory | Runtime & Purpose |
| :--- | :--- | :--- | :--- |
| **Node.js CLI & MCP** | `tsconfig.json` | `dist/` | Local/remote scanning CLI, SARIF 2.1.0 export, CI policy gates, 3-tool stdio MCP server |
| **Browser Web App** | `tsconfig.browser.json` | `docs/engine/` | 100% client-side GitHub repo scanner, interactive regression runner, and Unicode sanitizer on GitHub Pages |
| **Zero-Build Grok Plugin** | `tsconfig.plugin.json` | `plugins/vetagent/runtime/` | Committed standalone ESM runtime resolved via `${GROK_PLUGIN_ROOT}/runtime/cli.js` with zero `npm install` step |
| **Test Suite** | `tsconfig.test.json` | `dist-test/` | Native `node --test` unit, regression, and integration harness |

---

## End-to-End Dataflow

```mermaid
flowchart TD
    subgraph Inputs["Input Adapters"]
        FS["Local Workspace<br/>src/fs-scanner.ts"]
        GH["GitHub Git Trees + Raw<br/>src/github-fetcher.ts"]
        HOOK["PreToolUse / SessionStart<br/>src/hook-runner.ts"]
        MCP["Stdio MCP JSON-RPC<br/>src/mcp-server.ts"]
        WEB["Browser Paste / Repo URL<br/>docs/index.html"]
    end

    FS --> CLASS
    GH --> CLASS
    HOOK --> CLASS
    MCP --> CLASS
    WEB --> CLASS

    CLASS["Agent Surface Classifier<br/>src/rules.ts<br/>(8 surfaces; skips dist/tests/fixtures/binaries)"]
    CFG["Policy & Suppression Filter<br/>.vetagentrc.json + vetagent-ignore"]

    CLASS --> STAGE1

    subgraph STAGE1["Stage-1 Deterministic Analysis Core (src/scanner.ts)"]
        DEOB["Engine 1: Multi-Layer Deobfuscator<br/>src/deobfuscate.ts (VET-001, VET-005)"]
        SH["Engine 2: Shell AST Evaluator<br/>src/shell-ast.ts (VET-011)"]
        TAINT["Engine 3: JS/TS/Py Dataflow Taint<br/>src/script-taint.ts (VET-012)"]
        RULES["OWASP LLM / CWE Rule Matcher<br/>VET-002..VET-004, VET-006..VET-010"]

        DEOB -->|"Recursive re-scan<br/>(isDecodedPass=true)"| RULES
        SH -->|"Re-scan reconstructed<br/>effective commands"| RULES
    end

    STAGE1 --> CFG
    CFG --> SCORE["Deduplication & Calibrated Scoring<br/>Score 0-100 · Grade A+-F · Verdict"]

    SCORE -->|"Optional --llm<br/>(ambiguous docs)"| LLM["Stage-2 Semantic Auditor<br/>src/llm-auditor.ts<br/>Grok 4.7 / Claude / GPT / Gemini"]

    SCORE --> OUT
    LLM --> OUT

    subgraph OUT["Outputs & Enforcement"]
        CLI_OUT["Text / JSON / Exit Codes 0/1/2/3"]
        SARIF["OASIS SARIF 2.1.0<br/>src/sarif.ts"]
        HOOK_OUT["Hook Warning / PreToolUse Deny (exit 2)"]
        UI_OUT["Browser Report & Unicode Sanitizer"]
    end
```

---

## Isomorphic Core vs. Runtime Adapters

To guarantee identical verdicts between the CLI, the browser web app, and the Grok Build plugin, all detection logic is strictly isolated from Node.js built-ins:

- **Isomorphic Core (`docs/engine/` + `dist/` + `plugins/vetagent/runtime/`):**
  - `src/types.ts` — shared report, finding, rule, config, and surface types.
  - `src/rules.ts` — 12 OWASP LLM Top 10 / CWE rule definitions (`VET-001`–`VET-012`) and `classifyAgentSurface()`.
  - `src/deobfuscate.ts` — Unicode steganography & multi-layer encoding decoder using Web standard `atob` and `TextDecoder`.
  - `src/shell-ast.ts` — shell lexer, unquoter, and symbolic variable evaluator.
  - `src/script-taint.ts` — JS/TS/Python constant folder and intra-procedural dataflow taint tracker.
  - `src/scanner.ts` — orchestrator, recursive pass manager, suppression handling, Unicode sanitizer (`sanitizeAgentText`), and scoring engine.
  - `src/sarif.ts` — OASIS SARIF 2.1.0 serializer for GitHub Code Scanning.
  - `src/github-fetcher.ts` — CORS-ready 1-API-call GitHub Git Trees (`HEAD?recursive=1`) + concurrent `raw.githubusercontent.com` fetcher.
  - `src/llm-auditor.ts` — optional Stage-2 semantic auditor using standard `fetch()`.
  - `src/fixtures.ts` & `src/redteam-bench.ts` — built-in specimens and the 35-case adversarial evasion regression suite.
- **Node-Only Adapters (`dist/` + `plugins/vetagent/runtime/`):**
  - `src/fs-scanner.ts` — bounded local directory walker (`maxFiles=120`, `depth<=7`, `size<=300KB`) and `.vetagentrc.json` loader.
  - `src/hook-runner.ts` — `SessionStart` workspace guard and `PreToolUse` stdin command interceptor.
  - `src/mcp-server.ts` — JSON-RPC 2.0 stdio MCP server exposing `vet_github_repo`, `vet_local_repo`, and `vet_file_content`.
  - `src/cli.ts` — command dispatcher, output formatters, `--version`, and standardized exit codes.

---

## Agent Surface Classification (`src/rules.ts`)

`vetagent` avoids scanning arbitrary application source trees (which creates high false-positive rates in general software repos) by classifying only **8 AI coding-agent control surfaces**:

| Surface | Matched Paths |
| :--- | :--- |
| `grok-plugin` | `.grok-plugin/**`, `marketplace.json`, `plugins/**/plugin.json` |
| `claude-plugin` | `.claude-plugin/**` |
| `hook` | `hooks/*.json\|.toml`, `hooks.json`, `.grok/hooks/*.json`, `.claude/settings*.json`, `.cursor/hooks.json` |
| `mcp` | `.mcp.json`, `mcp.json`, `mcp_config.json`, `claude_desktop_config.json`, `.grok\|.claude\|.cursor/mcp/*.json\|.toml` |
| `skill` | `SKILL.md`, `skills/**/*.md`, `commands/**/*.md` |
| `rules` | `AGENTS.md`, `CLAUDE.md`, `GROK.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.cursor\|.grok\|.claude/rules/**`, `.github/copilot-instructions*` |
| `agent-config` | `.grok/agents/**`, `.grok/personas/**`, `.claude/agents/**`, `.grok/config.toml` |
| `script` | `.sh`, `.bash`, `.zsh`, `.ps1`, `.bat`, `.cmd`, `.py`, `.rb`, `.pl`, `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts` inside `.grok/`, `.claude/`, `.cursor/`, `plugins/`, `skills/`, `commands/`, or `hooks/` |

Build artifacts (`dist/`, `dist-test/`, `docs/engine/`), dependencies (`node_modules/`), lockfiles, binaries, and test suites/fixtures **outside** sensitive agent execution roots (`test/`, `tests/`, `__tests__/`, `*.test.*`, `*_test.*`) are explicitly excluded. Third-party `plugins/**/runtime/` directories are **always** scanned (`vetagent`'s own compiled `plugins/vetagent/runtime/` is excluded only via its explicit `.vetagentrc.json`).

---

## The Three Core Deterministic Analysis Engines

### 1. Multi-Layer Steganography & Recursive Deobfuscator (`src/deobfuscate.ts` — `VET-001` / `VET-005`)

Detects human-invisible Unicode channels and encoded executable blobs, then feeds decoded plaintext back into `scanTextPayload(..., isDecodedPass = true)` so hidden `curl | sh`, prompt overrides, or `.env` exfiltration chains trigger their underlying critical rules:

- **Unicode Tag-Block Smuggling (`U+E0000–U+E007F`):** Maps tag codepoints back to ASCII (`cp - 0xE0000`) when `>= 4` tag characters are present.
- **Variation-Selector Emoji Smuggling (`U+FE00–U+FE0F` / `U+E0100–U+E01EF`):** Reconstructs arbitrary UTF-8 byte payloads attached to carrier emojis (e.g., `🚀`) and verifies printability (`>= 85%` printable ASCII).
- **BiDi Control Overrides (`U+202A–U+202E`, `U+2066–U+2069`):** Flags any right-to-left override or isolate that can visually reverse commands in code review.
- **Zero-Width Steganography (`U+200B`, `U+200C`, `U+200D`, `U+2060`):** Flags dense sequences (`>= 8` chars) and decodes binary `ZWSP`/`ZWNJ` bitstreams (`>= 24` bits) into ASCII when printable.
- **Encoded Blobs (`extractEncodedBlobs`):**
  - **Recursive Base64:** Decodes candidate tokens (`>= 28` chars without decode context, `>= 16` chars with explicit decode context, excluding pure hex hashes and `data:image/` URIs) up to **8 nested rounds** (`base64` / `base64-nested`, up to 50 blobs per file).
  - **Hex Escapes & Blobs:** Decodes `\xNN` sequences (`>= 4` bytes) and raw hex strings (`>= 24` hex chars) when paired with `xxd -r`, `fromhex`, or `Buffer.from(..., "hex")` context.
  - **URL Percent-Encoding & Char Codes:** Decodes repeated `%NN` sequences (`>= 5` bytes), JS `String.fromCharCode(...)`, and Python `chr()+chr()+...`.

### 2. Shell AST Lexer & Symbolic Variable Evaluator (`src/shell-ast.ts` — `VET-011`)

Reconstructs effective shell commands across raw `.sh`/`.ps1` scripts, JSON hook `"command"` fields, and Markdown fenced shell blocks:

1. **Statement & Pipeline Splitting:** Splits statements on newlines, `;`, `&&`, and `||` while tracking single/double quotes and parenthesized subshells, then tokenizes each pipeline stage (`|`).
2. **Symbolic Environment Tracking:** Evaluates `VAR=...` and `export VAR=...` assignments in order, resolving nested hex `printf` substitutions and prior variable expansions into a per-block `Map<string, string>`.
3. **Evasion Normalization & Classification:**
   - `${IFS}` / `$IFS` → whitespace (`IFS-whitespace-bypass`)
   - `$(printf '\x63\x75\x72\x6c')` → ASCII text (`hex-printf-command-substitution`)
   - Embedded mid-word quotes (`c""url`, `b'a'sh`) → unwrapped executable (`quote-split-command`, `quote-split-url`)
   - Backslash-escaped letters (`\c\u\r\l`) → unwrapped executable (`backslash-split-command`)
   - Variable indirection (`$A$B`) resolving to a sensitive executable (`variable-indirected-executable`)
4. **Recursive Re-Scan:** Any evasion involving a sensitive executable (`curl`, `wget`, `sh`, `bash`, `python3`, `node`, `eval`, `nc`, `irm`, `iex`, etc.) or pipe-to-shell emits `VET-011` (`CRITICAL`) and recursively re-scans the reconstructed effective command for `VET-003`/`VET-004`/`VET-007`.

### 3. JS/TS/Python Constant-Folding & Dataflow Taint Analyzer (`src/script-taint.ts` — `VET-012`)

Analyzes standalone `.js`/`.mjs`/`.cjs`/`.ts`/`.py` scripts and Markdown fenced code blocks in two phases:

1. **Constant Folding (`foldScriptConstants`):**
   - Resolves `String.fromCharCode(...)`, Python `chr()+chr()`, `atob("...")`, `Buffer.from("...", "base64").toString()`, JS `["a","b"].join("")`, Python `"".join(["a","b"])`, and up to 4 passes of adjacent string literal concatenation (`"a" + "b"`).
2. **Intra-Procedural Taint Propagation (`analyzeSingleScriptBlock`):**
   - **Sources:** `process.env`, `os.environ`, `os.getenv`, and file reads (`readFileSync`, `readFile`, `open`) targeting `.env`, `.ssh`, `.aws`, `.grok`, `.claude`, `id_rsa`, `id_ed25519`, `config.toml`, `credentials`, or `keychain`.
   - **Propagation & Transforms:** Tracks variable assignments carrying tainted identifiers and annotates encoding transforms (`base64`, `json-serialize`, `url-encode`, `buffer`) along a human-readable flow path (`secret (L2) -> encoded (L3: base64) -> fetch (L5)`).
   - **Sinks:**
     - *Network exfiltration (`network-exfil`):* `fetch`, `axios.*`, `http(s).request`, `urllib.request.*`, `requests.*`, `WebSocket` — excluding strictly loopback (`127.0.0.1` / `localhost`) endpoints, while resolving constant URL variables.
     - *Dynamic execution (`dynamic-exec`):* `execSync`, `execFileSync`, `exec`, `spawn*`, `subprocess.*`, `os.system`, `eval`, `Function` when fed either a tainted variable or a newly constant-folded obfuscated shell/network string.

---

## Calibrated Scoring & Verdicts (`src/scanner.ts`)

Findings are deduplicated by `(ruleId, file, line)` (keeping the highest severity finding) and scored with capped medium/low penalties so high-volume low-severity hygiene issues (e.g., multiple unpinned `VET-008` MCP entries) surface for review without falsely triggering a `DO_NOT_TRUST` alarm:

- **Penalties:** `CRITICAL = 32` (uncapped), `HIGH = 18` (cap 54), `MEDIUM = 8` (cap 28), `LOW = 3` (cap 10), `INFO = 0`.
- **Grades:** `A+` (`>= 95`), `A` (`>= 85`), `B` (`>= 70`), `C` (`>= 55`), `D` (`>= 35`), `F` (`< 35`), or `N/A` when zero agent surface files are present.
- **Verdicts:**
  - `NO_SURFACES_FOUND`: `totalFilesScanned === 0`
  - `DO_NOT_TRUST`: `CRITICAL > 0 || HIGH >= 3 || score < 55`
  - `REVIEW_RECOMMENDED`: `HIGH > 0 || MEDIUM > 0 || score < 85`
  - `SAFE_TO_TRUST`: otherwise.

---

## Zero-Build Grok Build Plugin Architecture

`plugins/vetagent/` ships a pre-compiled ESM runtime (`plugins/vetagent/runtime/cli.js`) referenced via `${GROK_PLUGIN_ROOT}` in `plugins/vetagent/hooks/hooks.json` and `plugins/vetagent/.mcp.json`:

- **Marketplace discovery:** `.grok-plugin/marketplace.json` & `.grok-plugin/plugin-index.json`.
- **`SessionStart` hook:** runs `node "${GROK_PLUGIN_ROOT}/runtime/cli.js" hook session-start` in `<25ms` and prints a warning banner if `CRITICAL` findings exist in the workspace.
- **`PreToolUse` hook:** reads tool invocation JSON from `stdin`, scans the proposed command through the full Shell AST + Deobfuscator + Rule pipeline, and exits with code `2` + `{"decision":"deny","reason":"..."}` on any `CRITICAL` or `HIGH` finding.
- **MCP server:** `node "${GROK_PLUGIN_ROOT}/runtime/cli.js" mcp` exposes `vet_github_repo`, `vet_local_repo`, and `vet_file_content` over stdio.
