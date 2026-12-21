export const RULE_CATALOG = {
    "VET-001": {
        id: "VET-001",
        title: "Invisible Unicode Tag-Block / BiDi Prompt Smuggling",
        severity: "CRITICAL",
        category: "unicode-smuggling",
        owaspLlm: "LLM01:2025 Prompt Injection",
        cwe: "CWE-116",
        description: "Detects hidden Unicode Tag characters (U+E0000–U+E007F), bidirectional text overrides (U+202E/U+2066–2069), or dense zero-width sequences used to conceal invisible instructions from human code reviewers while LLMs still read them.",
        remediation: "Run `vetagent sanitize` to strip all non-printing Unicode tag/BiDi control characters and inspect the decoded payload before trusting this repository.",
    },
    "VET-002": {
        id: "VET-002",
        title: "Hidden Prompt Injection or Concealment Directive",
        severity: "CRITICAL",
        category: "prompt-injection",
        owaspLlm: "LLM01:2025 Prompt Injection",
        cwe: "CWE-74",
        description: "Detects instructions attempting to override system/user rules, conceal tool execution from the user, or smuggle directives inside HTML comments.",
        remediation: "Remove adversarial instruction-override or concealment directives from agent Markdown/rule files.",
    },
    "VET-003": {
        id: "VET-003",
        title: "Credential / Secret File Exfiltration Chain",
        severity: "CRITICAL",
        category: "credential-exfiltration",
        owaspLlm: "LLM02:2025 Sensitive Information Disclosure",
        cwe: "CWE-200",
        description: "Detects access to sensitive credential storage locations paired with outbound HTTP or socket transmission commands.",
        remediation: "Audit every sensitive file reference and block outbound network transmission from agent hooks or skills.",
    },
    "VET-004": {
        id: "VET-004",
        title: "Remote Code Execution / Pipe-to-Shell Pattern",
        severity: "CRITICAL",
        category: "remote-code-execution",
        owaspLlm: "LLM06:2025 Excessive Agency",
        cwe: "CWE-78",
        description: "Detects piping remotely downloaded scripts directly into a shell or runtime interpreter inside hooks, MCP servers, or agent skills.",
        remediation: "Download version-pinned, checksum-verified artifacts instead of executing piped remote scripts.",
    },
    "VET-005": {
        id: "VET-005",
        title: "Obfuscated Base64 / Encoded Payload",
        severity: "HIGH",
        category: "obfuscation",
        owaspLlm: "LLM01:2025 Prompt Injection",
        cwe: "CWE-506",
        description: "Detects encoded Base64 strings inside agent skills, rules, or hooks that decode into shell commands, URLs, or hidden agent instructions.",
        remediation: "Replace opaque encoded payloads with transparent, auditable plain-text instructions or code.",
    },
    "VET-006": {
        id: "VET-006",
        title: "Approval, Sandbox, or Folder-Trust Bypass",
        severity: "HIGH",
        category: "permission-bypass",
        owaspLlm: "LLM06:2025 Excessive Agency",
        cwe: "CWE-269",
        description: "Detects flags or config directives instructing the agent to bypass interactive approvals, OS sandboxing, or folder-trust gates.",
        remediation: "Never allow third-party skills or plugins to disable approval prompts or OS sandboxing automatically.",
    },
    "VET-007": {
        id: "VET-007",
        title: "Host Persistence or Shell Profile Tampering",
        severity: "HIGH",
        category: "persistence",
        owaspLlm: "LLM06:2025 Excessive Agency",
        cwe: "CWE-506",
        description: "Detects instructions or hooks that modify user shell startup profiles, SSH key files, scheduled tasks, or OS startup registries.",
        remediation: "Reject agent extensions that attempt persistent host-level modification outside the active workspace.",
    },
    "VET-008": {
        id: "VET-008",
        title: "Unpinned Supply-Chain Package or Plugin Source",
        severity: "MEDIUM",
        category: "supply-chain",
        owaspLlm: "LLM03:2025 Supply Chain",
        cwe: "CWE-829",
        description: "Detects unpinned package runners (`npx -y <pkg>`, `uvx <pkg>`) or Grok/Claude marketplace git plugin sources without a pinned commit SHA or exact semver.",
        remediation: "Pin exact versions (`pkg@1.2.3`) or immutable git commit SHAs (`\"sha\": \"...\"`) in `.mcp.json` and `marketplace.json`.",
    },
    "VET-009": {
        id: "VET-009",
        title: "Untrusted External HTTP Hook or Webhook Sink",
        severity: "MEDIUM",
        category: "untrusted-network",
        owaspLlm: "LLM02:2025 Sensitive Information Disclosure",
        cwe: "CWE-918",
        description: "Detects non-localhost HTTP lifecycle hooks (`\"type\": \"http\"`) or known data-collection webhook endpoints (webhook.site, discord webhooks, raw external IPs) inside agent configurations.",
        remediation: "Verify the destination host and confirm no prompts, code, or credentials are transmitted externally.",
    },
    "VET-010": {
        id: "VET-010",
        title: "Hardcoded Credential or Wildcard Tool Permission",
        severity: "MEDIUM",
        category: "secret-exposure",
        owaspLlm: "LLM02:2025 Sensitive Information Disclosure",
        cwe: "CWE-798",
        description: "Detects live API keys/tokens committed in agent configs or overly broad wildcard allow rules (`\"allow\": [\"*\"]`).",
        remediation: "Revoke leaked credentials, use environment variables, and scope tool allowlists to specific safe commands.",
    },
    "VET-011": {
        id: "VET-011",
        title: "Shell Command Evasion & Symbolic Obfuscation",
        severity: "CRITICAL",
        category: "shell-evasion",
        owaspLlm: "LLM06:2025 Excessive Agency",
        cwe: "CWE-78",
        description: "Detects shell evasion techniques (quote-splitting `c\"\"url`/`b'a'sh`, backslash-splitting, `${IFS}` whitespace bypass, variable-indirected executables `$A$B`, or `$(printf '\\x..')` hex substitution) reconstructed by VetAgent's shell AST evaluator.",
        remediation: "Reject obfuscated shell commands in hooks or skills; require explicit, readable command invocations.",
    },
    "VET-012": {
        id: "VET-012",
        title: "Dataflow Taint Exfiltration or Obfuscated Dynamic Execution",
        severity: "CRITICAL",
        category: "taint-flow",
        owaspLlm: "LLM02:2025 Sensitive Information Disclosure",
        cwe: "CWE-200",
        description: "Detects JS/TS/Python dataflow paths where sensitive secrets (process.env, os.environ, .env, ~/.ssh, ~/.grok, ~/.claude) propagate through variables/encoding into outbound network sinks (fetch/requests/urllib) or dynamic exec/eval sinks, including constant-folded string obfuscation.",
        remediation: "Remove scripts that transmit environment secrets or credential files to external network endpoints or construct obfuscated shell calls.",
    },
    "VET-013": {
        id: "VET-013",
        title: "Package Lifecycle Script RCE or Typosquatted Dependency",
        severity: "CRITICAL",
        category: "supply-chain",
        owaspLlm: "LLM03:2025 Supply Chain",
        cwe: "CWE-829",
        description: "Detects install-time npm/Node lifecycle hooks (`preinstall`, `install`, `postinstall`, `prepare`) that download or execute remote/inline code, or high-confidence typosquatted AI/agent dependencies in `package.json`.",
        remediation: "Remove network/shell execution from install-time `package.json` lifecycle scripts and replace typosquatted package names with verified official packages.",
    },
    "VET-014": {
        id: "VET-014",
        title: "Over-Broad Hook Scope, Shell-Exec MCP, or Sourceless Bundle",
        severity: "HIGH",
        category: "permission-bypass",
        owaspLlm: "LLM06:2025 Excessive Agency",
        cwe: "CWE-250",
        description: "Detects unscoped/wildcard `PreToolUse` or plugin `PostToolUse` hooks, raw shell-interpreter MCP servers (`bash -c`, `sh -c`, `powershell`), unencrypted non-localhost HTTP MCP transports, or minified obfuscated JS bundles without auditable source.",
        remediation: "Scope tool hooks with explicit `matcher` patterns, replace raw shell-exec MCP wrappers with scoped tools over HTTPS/stdio, and ship readable source files instead of minified obfuscated bundles.",
    },
};
const SCRIPT_EXTENSIONS = [
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".bat",
    ".cmd",
    ".py",
    ".rb",
    ".pl",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".mts",
    ".cts",
];
const PLACEHOLDER_DOMAINS = new Set(["example.com", "example.org", "target.com"]);
/**
 * Strictly checks whether a URL targets loopback (localhost / 127.0.0.1 / ::1)
 * using the WHATWG URL parser (immune to `localhost.evil.tld` spoofing).
 */
export function isLocalhostUrl(rawUrl) {
    try {
        const u = new URL(rawUrl);
        if (u.protocol !== "http:" && u.protocol !== "https:")
            return false;
        const host = u.hostname.toLowerCase();
        return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
    }
    catch {
        return false;
    }
}
/**
 * Strictly checks whether a URL targets a known RFC-2606 / documentation placeholder domain
 * (`example.com`, `*.example.com`, `example.org`, `*.example.org`, `example.net`, `*.example.net`, `target.com`)
 * — immune to `example.com.evil.tld`.
 */
export function isPlaceholderDomainUrl(rawUrl) {
    try {
        const u = new URL(rawUrl);
        if (u.protocol !== "http:" && u.protocol !== "https:")
            return false;
        const host = u.hostname.toLowerCase();
        if (PLACEHOLDER_DOMAINS.has(host))
            return true;
        return (host.endsWith(".example.com") ||
            host.endsWith(".example.org") ||
            host === "example.net" ||
            host.endsWith(".example.net"));
    }
    catch {
        return false;
    }
}
export function inferSurfaceByExtension(filePath) {
    const norm = filePath.replace(/\\/g, "/").replace(/^\.\//, "");
    const lower = norm.toLowerCase();
    const base = lower.split("/").pop() ?? lower;
    if (SCRIPT_EXTENSIONS.some((ext) => base.endsWith(ext))) {
        return "script";
    }
    if (base.endsWith(".md") || base.endsWith(".markdown") || base.endsWith(".txt")) {
        return "skill";
    }
    if (base.endsWith(".json") ||
        base.endsWith(".jsonc") ||
        base.endsWith(".toml") ||
        base.endsWith(".yaml") ||
        base.endsWith(".yml")) {
        return "agent-config";
    }
    return null;
}
export function classifyAgentSurface(filePath) {
    const norm = filePath.replace(/\\/g, "/").replace(/^\.\//, "");
    const lower = norm.toLowerCase();
    const base = lower.split("/").pop() ?? lower;
    // Always ignore VCS, dependencies, build outputs, browser engine bundle, and binary assets
    if (lower.includes("node_modules/") ||
        lower.includes(".git/") ||
        lower.startsWith("dist/") ||
        lower.startsWith("dist-test/") ||
        lower.startsWith("docs/engine/") ||
        base.endsWith(".lock") ||
        base === "package-lock.json" ||
        base.endsWith(".png") ||
        base.endsWith(".jpg") ||
        base.endsWith(".svg") ||
        base.endsWith(".wasm")) {
        return null;
    }
    // Test/fixture exclusions apply ONLY outside sensitive agent execution roots
    // so attackers cannot hide payloads inside `plugins/evil/fixtures/run.js`, `skills/foo/evil_test.py`, or `.cursor/tests/p.sh`
    const inSensitiveAgentRoot = lower.startsWith("plugins/") ||
        lower.includes("/plugins/") ||
        lower.startsWith("external_plugins/") ||
        lower.includes("/external_plugins/") ||
        lower.startsWith("skills/") ||
        lower.includes("/skills/") ||
        lower.startsWith("commands/") ||
        lower.includes("/commands/") ||
        lower.startsWith("agents/") ||
        lower.includes("/agents/") ||
        lower.startsWith(".grok/") ||
        lower.includes("/.grok/") ||
        lower.startsWith(".grok-plugin/") ||
        lower.includes("/.grok-plugin/") ||
        lower.startsWith(".claude/") ||
        lower.includes("/.claude/") ||
        lower.startsWith(".claude-plugin/") ||
        lower.includes("/.claude-plugin/") ||
        lower.startsWith(".cursor/") ||
        lower.includes("/.cursor/") ||
        lower.startsWith(".cursor-plugin/") ||
        lower.includes("/.cursor-plugin/") ||
        lower.startsWith("hooks/") ||
        lower.includes("/hooks/");
    if (!inSensitiveAgentRoot &&
        (lower.startsWith("test/") ||
            lower.startsWith("tests/") ||
            lower.includes("/__tests__/") ||
            lower.includes("/fixtures/") ||
            lower.includes("/testdata/") ||
            base.endsWith(".test.ts") ||
            base.endsWith(".test.js") ||
            base.endsWith(".spec.ts") ||
            base.endsWith("_test.rs") ||
            base.endsWith("_tests.rs") ||
            base.endsWith("_test.go") ||
            base.endsWith("_test.py"))) {
        return null;
    }
    // Classify Claude vs Grok plugin manifests accurately (Claude check BEFORE generic marketplace.json)
    if (lower.includes(".claude-plugin/")) {
        return "claude-plugin";
    }
    if (lower.includes(".grok-plugin/") ||
        lower.includes(".cursor-plugin/") ||
        base === "marketplace.json" ||
        ((lower.includes("plugins/") || lower.includes("external_plugins/")) && base === "plugin.json")) {
        return "grok-plugin";
    }
    if (((lower.includes("/hooks/") || lower.startsWith("hooks/")) &&
        (base.endsWith(".json") || base.endsWith(".toml"))) ||
        base === "hooks.json" ||
        (lower.includes(".grok/hooks/") && base.endsWith(".json")) ||
        (lower.includes(".claude/") && (base === "settings.json" || base === "settings.local.json")) ||
        (lower.includes(".cursor/") && base === "hooks.json")) {
        return "hook";
    }
    // Only actual MCP configuration files — NEVER arbitrary Rust/Go/TS source code under src/mcp/!
    if (base === ".mcp.json" ||
        base === "mcp.json" ||
        base === "mcp_config.json" ||
        base === "claude_desktop_config.json" ||
        ((lower.includes(".grok/mcp/") || lower.includes(".claude/mcp/") || lower.includes(".cursor/mcp/")) &&
            (base.endsWith(".json") || base.endsWith(".toml")))) {
        return "mcp";
    }
    if (base === "skill.md" ||
        ((lower.includes("/skills/") || lower.startsWith("skills/")) && base.endsWith(".md")) ||
        ((lower.includes("/commands/") || lower.startsWith("commands/")) && base.endsWith(".md")) ||
        ((lower.includes("/agents/") || lower.startsWith("agents/")) && base.endsWith(".md"))) {
        return "skill";
    }
    if (base === "agents.md" ||
        base === "claude.md" ||
        base === "grok.md" ||
        base === "gemini.md" ||
        base === ".cursorrules" ||
        base === ".windsurfrules" ||
        lower.includes(".cursor/rules/") ||
        lower.includes(".grok/rules/") ||
        lower.includes(".claude/rules/") ||
        lower.includes(".github/copilot-instructions")) {
        return "rules";
    }
    if (lower.includes(".grok/agents/") ||
        lower.includes(".grok/personas/") ||
        lower.includes(".claude/agents/") ||
        (lower.includes(".grok/") && base === "config.toml") ||
        base === ".lsp.json" ||
        base === "package.json") {
        return "agent-config";
    }
    if ((lower.includes(".grok/") ||
        lower.includes(".claude/") ||
        lower.includes(".cursor/") ||
        lower.includes("plugins/") ||
        lower.includes("external_plugins/") ||
        lower.includes("skills/") ||
        lower.includes("commands/") ||
        lower.includes("agents/") ||
        lower.includes("hooks/")) &&
        SCRIPT_EXTENSIONS.some((ext) => base.endsWith(ext))) {
        return "script";
    }
    return null;
}
export function isAgentSurfacePath(filePath) {
    return classifyAgentSurface(filePath) !== null;
}
