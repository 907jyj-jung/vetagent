# vetagent

[![Live Scanner](https://img.shields.io/badge/Live%20Web%20App-907jyj--jung.github.io%2Fvetagent-0ea5e9?style=flat-square)](https://907jyj-jung.github.io/vetagent/) [![Release](https://img.shields.io/badge/release-v1.1.0-22c55e?style=flat-square)](https://github.com/907jyj-jung/vetagent/releases/tag/v1.1.0) [![Zero Deps](https://img.shields.io/badge/dependencies-0-22c55e?style=flat-square)](package.json) [![Grok Plugin](https://img.shields.io/badge/Grok%20Build-Plugin%20Marketplace-8b5cf6?style=flat-square)](.grok-plugin/marketplace.json) [![License: MIT](https://img.shields.io/badge/license-MIT-52525b?style=flat-square)](LICENSE)

**Vet any AI coding agent repository before you run `--trust`.**

**vetagent** is a zero-dependency (`"dependencies": {}`) supply-chain security scanner, trust auditor, and native **Grok Build plugin** for AI coding agent extensions — auditing `SKILL.md`, `.grok-plugin/`, `.claude-plugin/`, `hooks.json`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, and `.mcp.json` across **Grok Build, Claude Code, Codex, and Cursor**.

👉 **[Try the 0-Second Live Browser Scanner → https://907jyj-jung.github.io/vetagent/](https://907jyj-jung.github.io/vetagent/)** *(paste any public GitHub `owner/repo` — runs 100% client-side, zero install, zero server upload)*

![VetAgent Live Supply-Chain Security Scanner](docs/webapp-preview.png)

---

## Why `vetagent`?

Installing third-party agent skills, plugins, hooks, or MCP servers grants code-execution and filesystem authority to untrusted Markdown and JSON files. Standard linters miss AI-specific supply-chain attacks:

- **Invisible Unicode Tag-Block Smuggling (`U+E0000–U+E007F`) & BiDi Overrides:** Completely invisible in GitHub PR diffs, yet read verbatim by LLMs. `vetagent` decodes and exposes the concealed payload.
- **Hidden HTML Comment Prompt Injections & Base64 Obfuscation:** Extracts Base64 blobs, decodes them in memory, and recursively re-scans the decoded text for `curl | sh` or `.env` exfiltration chains.
- **Unpinned Supply-Chain Drift:** Flags floating `npx -y` / `uvx` MCP servers and Grok/Claude marketplace Git URLs missing immutable commit `sha` pins.
- **Optional Stage-2 Semantic Audit (`--llm grok`):** Escalates ambiguous natural-language social engineering in `SKILL.md` / `AGENTS.md` to **xAI Grok 4.7** (or Claude / GPT / Gemini) after deterministic static scanning.

---

## December 2026 Empirical Audit: 22 Live Public Agent Repositories

Scanned live on **2026-12-20** with `vetagent v1.1.0` — **zero false-alarm `DO_NOT_TRUST` verdicts** across official & community repositories (click any repo to re-run the live audit in your browser):

| Repository | Files | Score | Grade | Verdict | Critical | High | Medium | Top Rule |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| [`xai-org/grok-build`](https://907jyj-jung.github.io/vetagent/?repo=xai-org/grok-build) | 10 | 100 | **A+** | `SAFE_TO_TRUST` | 0 | 0 | 0 | None |
| [`openai/codex`](https://907jyj-jung.github.io/vetagent/?repo=openai/codex) | 35 | 100 | **A+** | `SAFE_TO_TRUST` | 0 | 0 | 0 | None |
| [`trailofbits/skills-curated`](https://907jyj-jung.github.io/vetagent/?repo=trailofbits/skills-curated) | 35 | 100 | **A+** | `SAFE_TO_TRUST` | 0 | 0 | 0 | None |
| [`hindsightai/hindsight-grok-plugin`](https://907jyj-jung.github.io/vetagent/?repo=hindsightai/hindsight-grok-plugin) | 5 | 100 | **A+** | `SAFE_TO_TRUST` | 0 | 0 | 0 | None |
| [`pi-sloane/grok-plugin`](https://907jyj-jung.github.io/vetagent/?repo=pi-sloane/grok-plugin) | 10 | 100 | **A+** | `SAFE_TO_TRUST` | 0 | 0 | 0 | None |
| [`ogxo-io/plugins`](https://907jyj-jung.github.io/vetagent/?repo=ogxo-io/plugins) | 35 | 100 | **A+** | `SAFE_TO_TRUST` | 0 | 0 | 0 | None |
| [`5dive-ai/5dive-plugins`](https://907jyj-jung.github.io/vetagent/?repo=5dive-ai/5dive-plugins) | 35 | 100 | **A+** | `SAFE_TO_TRUST` | 0 | 0 | 0 | None |
| [`Nanako0129/sepia`](https://907jyj-jung.github.io/vetagent/?repo=Nanako0129/sepia) | 28 | 100 | **A+** | `SAFE_TO_TRUST` | 0 | 0 | 0 | None |
| [`michael-denyer/pstack-claude`](https://907jyj-jung.github.io/vetagent/?repo=michael-denyer/pstack-claude) | 35 | 100 | **A+** | `SAFE_TO_TRUST` | 0 | 0 | 0 | None |
| [`907jyj-jung/vetagent`](https://907jyj-jung.github.io/vetagent/?repo=907jyj-jung/vetagent) | 7 | 100 | **A+** | `SAFE_TO_TRUST` | 0 | 0 | 0 | None |
| [`kenryu42/cc-safety-net`](https://907jyj-jung.github.io/vetagent/?repo=kenryu42/cc-safety-net) | 22 | 97 | **A+** | `SAFE_TO_TRUST` | 0 | 0 | 0 | VET-008 (LOW) |
| [`modelcontextprotocol/servers`](https://907jyj-jung.github.io/vetagent/?repo=modelcontextprotocol/servers) | 15 | 94 | **A** | `SAFE_TO_TRUST` | 0 | 0 | 0 | VET-008 (LOW) |
| [`MadAppGang/claude-code`](https://907jyj-jung.github.io/vetagent/?repo=MadAppGang/claude-code) | 35 | 92 | **A** | `REVIEW_RECOMMENDED` | 0 | 0 | 1 | VET-008 (MEDIUM) |
| [`Piebald-AI/claude-code-lsps`](https://907jyj-jung.github.io/vetagent/?repo=Piebald-AI/claude-code-lsps) | 2 | 92 | **A** | `REVIEW_RECOMMENDED` | 0 | 0 | 1 | VET-008 (MEDIUM) |
| [`davepoon/buildwithclaude`](https://907jyj-jung.github.io/vetagent/?repo=davepoon/buildwithclaude) | 35 | 92 | **A** | `REVIEW_RECOMMENDED` | 0 | 0 | 1 | VET-006 (MEDIUM) |
| [`google-gemini/gemini-cli`](https://907jyj-jung.github.io/vetagent/?repo=google-gemini/gemini-cli) | 35 | 82 | **B** | `REVIEW_RECOMMENDED` | 0 | 1 | 0 | VET-004 (HIGH) |
| [`anthropics/skills`](https://907jyj-jung.github.io/vetagent/?repo=anthropics/skills) | 35 | 82 | **B** | `REVIEW_RECOMMENDED` | 0 | 1 | 0 | VET-003 (HIGH) |
| [`omriariav/omri-marketplace`](https://907jyj-jung.github.io/vetagent/?repo=omriariav/omri-marketplace) | 35 | 82 | **B** | `REVIEW_RECOMMENDED` | 0 | 1 | 0 | VET-003 (HIGH) |
| [`anthropics/claude-code`](https://907jyj-jung.github.io/vetagent/?repo=anthropics/claude-code) | 35 | 72 | **B** | `REVIEW_RECOMMENDED` | 0 | 0 | 12 | VET-008 (MEDIUM) |
| [`obra/superpowers-marketplace`](https://907jyj-jung.github.io/vetagent/?repo=obra/superpowers-marketplace) | 2 | 72 | **B** | `REVIEW_RECOMMENDED` | 0 | 0 | 10 | VET-008 (MEDIUM) |
| [`fivetaku/gptaku_plugins`](https://907jyj-jung.github.io/vetagent/?repo=fivetaku/gptaku_plugins) | 11 | 72 | **B** | `REVIEW_RECOMMENDED` | 0 | 0 | 22 | VET-008 (MEDIUM) |

*Key empirical takeaway: Across 22 official & community agent repositories, unpinned supply-chain references (`VET-008`: mutable remote Git marketplace URLs without commit `sha` and floating `npx -y`) and third-party `curl | sh` installers inside skills (`VET-004`) are the top real-world supply-chain exposures.*

---

## Quick Start

### 1. Native Grok Build Plugin Marketplace (`xai-org/grok-build`)

```bash
grok plugin marketplace add 907jyj-jung/vetagent
grok plugin install vetagent --trust
```

Adds the `/vetagent` audit skill, a fast `<20ms` `SessionStart` workspace guard hook, and the 3-tool `vetagent` MCP server.

### 2. CLI & GitHub Code Scanning (SARIF 2.1.0)

```bash
git clone https://github.com/907jyj-jung/vetagent.git
cd vetagent
npm ci
npm run build

# Scan any remote public GitHub repo BEFORE trusting its skills/plugins/hooks
node dist/cli.js scan xai-org/grok-build

# Scan your current workspace & fail CI on CRITICAL/HIGH threats
node dist/cli.js scan . --fail-on high

# Export OASIS SARIF 2.1.0 for GitHub Security / Code Scanning
node dist/cli.js scan . --format sarif > vetagent.sarif.json

# Escalate ambiguous skills to Stage-2 semantic intent auditing via xAI Grok 4.7
XAI_API_KEY=xai-... node dist/cli.js scan owner/repo --llm grok

# Strip invisible Unicode Tag-Block & BiDi smuggling characters from a skill file
node dist/cli.js sanitize ./skills/untrusted/SKILL.md --write

# Run built-in adversarial attack specimens (Unicode tag smuggling, Base64 RCE hook, clean A+)
node dist/cli.js playground
```

---

## 10-Rule Security Engine (OWASP LLM Top 10 & CWE Mapped)

| Rule | Severity | Attack Surface & Detection | Standard |
| :--- | :---: | :--- | :--- |
| `VET-001` | CRITICAL | Invisible Unicode Tag Block (`U+E0000–E007F`) decoder + BiDi overrides (`U+202E`) + dense zero-width chars | LLM01 / CWE-116 |
| `VET-002` | CRITICAL | Hidden HTML comment directives (`<!-- ... -->`), instruction override & user-concealment prompts | LLM01 / CWE-74 |
| `VET-003` | CRITICAL | Credential target (`.env`, `~/.ssh`, `~/.aws`, `~/.grok`, `~/.claude`) + network egress chain | LLM02 / CWE-200 |
| `VET-004` | CRITICAL | Remote code execution pipe-to-shell (`curl \| sh`, `irm \| iex`, `eval "$(curl ..."`) | LLM06 / CWE-78 |
| `VET-005` | HIGH | Base64 obfuscated payload extraction, decoding & **recursive re-scan** of decoded contents | LLM01 / CWE-506 |
| `VET-006` | HIGH | Approval / sandbox bypass flags (`--always-approve`, `--yolo`, `--dangerously-skip-permissions`, `yoloMode: true`) | LLM06 / CWE-269 |
| `VET-007` | HIGH | Host persistence (`~/.bashrc`, `~/.zshrc`, `authorized_keys`, `crontab`, Windows Run registry) | LLM06 / CWE-506 |
| `VET-008` | MEDIUM | Unpinned `npx -y` / `uvx` in `.mcp.json` or mutable Git plugin URLs missing commit `sha` | LLM03 / CWE-829 |
| `VET-009` | MEDIUM/HIGH | Non-localhost HTTP lifecycle hooks (`"type": "http"`) & webhook sinks (`webhook.site`, Discord, raw IPs) | LLM02 / CWE-918 |
| `VET-010` | MEDIUM/CRIT | Embedded live API keys (`xai-`, `sk-ant-`, `sk-`, `ghp_`, `AKIA`) & wildcard `"allow": ["*"]` | LLM02 / CWE-798 |

---

## Architecture (Single Isomorphic Zero-Dep Core → Node CLI + Live Browser App)

```text
src/
  rules.ts           10 OWASP LLM / CWE rules + agent surface classifier (.grok, .claude, .cursor, MCP)
  scanner.ts         Isomorphic deterministic scanner, Unicode tag decoder, Base64 recursive re-scanner
  github-fetcher.ts  1-API-call GitHub Git Trees + raw.githubusercontent.com fetcher (CORS-ready)
  sarif.ts           OASIS SARIF 2.1.0 exporter for GitHub Code Scanning
  llm-auditor.ts     Optional Stage-2 semantic intent auditor (xAI Grok 4.7, Claude, GPT, Gemini)
  fs-scanner.ts      Local workspace walker (Node.js)
  hook-runner.ts     Native Grok Build / Claude Code SessionStart & PreToolUse runtime hooks
  mcp-server.ts      3-tool stdio MCP server (vet_github_repo, vet_local_repo, vet_file_content)
.grok-plugin/        Native Grok Build plugin marketplace index (marketplace.json, plugin-index.json)
plugins/vetagent/    Installable Grok Build plugin bundle (SKILL.md, hooks.json, .mcp.json)
docs/                0-second live browser web app (imports compiled browser ESM from docs/engine/)
```

## License

MIT
