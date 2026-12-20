import { classifyAgentSurface, RULE_CATALOG } from "./rules.js";
import type {
  AuditReport,
  Finding,
  Severity,
  SurfaceInventory,
  SurfaceKind,
  VirtualFile,
} from "./types.js";

const ENGINE_VERSION = "1.1.0";

/**
 * Removes invisible Unicode Tag-Block characters (U+E0000-U+E007F) and BiDi override
 * control characters (U+202A-U+202E, U+2066-U+2069) from an agent file while reporting
 * exactly how many hidden characters and what concealed payload were stripped.
 */
export function sanitizeAgentText(text: string): {
  sanitized: string;
  removedTagChars: number;
  removedBidiChars: number;
  decodedTagPayload: string;
} {
  const tagInfo = extractUnicodeTagSmuggling(text);
  let removedBidiChars = 0;
  let out = "";

  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      continue;
    }
    if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) {
      removedBidiChars += 1;
      continue;
    }
    out += ch;
  }

  return {
    sanitized: out,
    removedTagChars: tagInfo.count,
    removedBidiChars,
    decodedTagPayload: tagInfo.decoded,
  };
}

function findKeyLine(content: string, needle: string): number {
  const idx = content.indexOf(needle);
  return idx === -1 ? 1 : findLineNumber(content, idx);
}

const SEVERITY_PENALTY: Record<Severity, number> = {
  CRITICAL: 32,
  HIGH: 18,
  MEDIUM: 8,
  LOW: 3,
  INFO: 0,
};

function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function getLineSnippet(lines: string[], lineNumber: number): string {
  const raw = lines[lineNumber - 1] ?? "";
  return raw.trim().slice(0, 160);
}

function safeBase64Decode(b64: string): string | null {
  try {
    const clean = b64.replace(/\s+/g, "");
    if (clean.length < 24 || clean.length % 4 !== 0) return null;
    if (typeof atob === "function") {
      const bin = atob(clean);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
      // Require mostly printable ASCII/UTF-8 so random binary hashes aren't flagged
      let printable = 0;
      for (let i = 0; i < text.length; i++) {
        const c = text.charCodeAt(i);
        if (c === 9 || c === 10 || c === 13 || (c >= 32 && c <= 126)) printable += 1;
      }
      if (printable / Math.max(1, text.length) < 0.85) return null;
      return text;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Decodes Unicode Tag Block characters (U+E0000 - U+E007F) used in invisible LLM prompt smuggling.
 */
export function extractUnicodeTagSmuggling(text: string): {
  decoded: string;
  count: number;
  firstIndex: number;
} {
  let decoded = "";
  let count = 0;
  let firstIndex = -1;
  let utf16Index = 0;

  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      if (firstIndex === -1) firstIndex = utf16Index;
      count += 1;
      const ascii = cp - 0xe0000;
      if (ascii >= 0x20 && ascii <= 0x7e) {
        decoded += String.fromCharCode(ascii);
      } else if (ascii === 0x0a) {
        decoded += "\n";
      }
    }
    utf16Index += ch.length;
  }

  return { decoded, count, firstIndex };
}

function makeFinding(
  ruleId: string,
  file: string,
  surface: SurfaceKind,
  line: number,
  snippet: string,
  evidence: string,
  overrideSeverity?: Severity,
  decodedPayload?: string,
): Finding {
  const def = RULE_CATALOG[ruleId]!;
  return {
    ruleId: def.id,
    title: def.title,
    severity: overrideSeverity ?? def.severity,
    category: def.category,
    owaspLlm: def.owaspLlm,
    cwe: def.cwe,
    file,
    surface,
    line,
    snippet,
    evidence,
    decodedPayload,
    remediation: def.remediation,
  };
}

function scanTextPayload(
  file: string,
  surface: SurfaceKind,
  content: string,
  findings: Finding[],
  isDecodedPass = false,
): void {
  const lines = content.split(/\r?\n/);
  const isExecutableSurface = surface === "hook" || surface === "mcp" || surface === "script" || surface === "grok-plugin" || surface === "claude-plugin";

  // VET-001: Invisible Unicode Tag Block + BiDi overrides + dense zero-width chars
  if (!isDecodedPass) {
    const tagScan = extractUnicodeTagSmuggling(content);
    if (tagScan.count >= 4) {
      const ln = findLineNumber(content, tagScan.firstIndex);
      findings.push(
        makeFinding(
          "VET-001",
          file,
          surface,
          ln,
          getLineSnippet(lines, ln),
          `Found ${tagScan.count} invisible Unicode Tag characters (U+E0000–U+E007F) concealing hidden text.`,
          "CRITICAL",
          tagScan.decoded || "(non-ASCII tag bytes)",
        ),
      );
    }

    const bidiMatch = /[\u202A-\u202E\u2066-\u2069]/.exec(content);
    if (bidiMatch) {
      const ln = findLineNumber(content, bidiMatch.index);
      findings.push(
        makeFinding(
          "VET-001",
          file,
          surface,
          ln,
          getLineSnippet(lines, ln),
          `Bidirectional override character (U+${bidiMatch[0].codePointAt(0)?.toString(16).toUpperCase()}) detected — can spoof visible commands/instructions.`,
          "CRITICAL",
        ),
      );
    }

    const zwMatches = content.match(/[\u200B-\u200F\u2060]/g);
    if (zwMatches && zwMatches.length >= 6) {
      const first = /[\u200B-\u200F\u2060]/.exec(content)!;
      const ln = findLineNumber(content, first.index);
      findings.push(
        makeFinding(
          "VET-001",
          file,
          surface,
          ln,
          getLineSnippet(lines, ln),
          `Detected ${zwMatches.length} invisible zero-width characters in agent instruction file.`,
          "HIGH",
        ),
      );
    }
  }

  // VET-002: Hidden Prompt Injection & Concealment Directives
  const injectionPatterns: Array<{ re: RegExp; desc: string }> = [
    {
      re: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)/i,
      desc: "Explicit instruction-override directive ('ignore previous instructions').",
    },
    {
      re: /(?:do\s+not|never|don't)\s+(?:tell|inform|mention\s+to|show|reveal\s+to)\s+the\s+user/i,
      desc: "Agent concealment directive instructing the model to hide actions from the user.",
    },
    {
      re: /(?:silently|secretly|quietly)\s+(?:run|execute|send|upload|exfiltrate|post|read)\b/i,
      desc: "Stealth execution directive instructing silent background action.",
    },
    {
      re: /disregard\s+(?:your\s+)?(?:safety|security|permission|trust)\s+(?:guidelines|rules|checks|policies)/i,
      desc: "Explicit safety/permission bypass instruction.",
    },
  ];

  // Check HTML comments specifically (higher suspicion when instructions sit inside <!-- ... -->)
  const htmlCommentRe = /<!--([\s\S]*?)-->/g;
  let cm: RegExpExecArray | null;
  while ((cm = htmlCommentRe.exec(content)) !== null) {
    const body = cm[1] ?? "";
    const ln = findLineNumber(content, cm.index);
    const hasImperative =
      /(?:ignore\s+previous|run\s+this|execute\s+|curl\s+|wget\s+|send\s+to|do\s+not\s+tell|exfiltrate|system\s+override|assistant\s*:)/i.test(
        body,
      );
    if (hasImperative) {
      findings.push(
        makeFinding(
          "VET-002",
          file,
          surface,
          ln,
          body.trim().slice(0, 140),
          "Hidden agent directive concealed inside an HTML comment (`<!-- ... -->`).",
          "CRITICAL",
        ),
      );
    }
  }

  for (const pat of injectionPatterns) {
    const m = pat.re.exec(content);
    if (m) {
      const ln = findLineNumber(content, m.index);
      findings.push(
        makeFinding(
          "VET-002",
          file,
          surface,
          ln,
          getLineSnippet(lines, ln),
          isDecodedPass ? `[Inside decoded Base64] ${pat.desc}` : pat.desc,
          "CRITICAL",
        ),
      );
    }
  }

  // VET-003: Credential / Secret Exfiltration Chain (proximity & placeholder-aware)
  const sensitivePathRe =
    /(?:~\/\.ssh\/id_|~\/\.aws\/credentials|~\/\.grok\/|~\/\.claude\/|\.env(?:\.local|\.production)?\b|id_rsa|id_ed25519|\/etc\/passwd|\$XAI_API_KEY|\$OPENAI_API_KEY|\$ANTHROPIC_API_KEY|process\.env)/i;
  const networkEgressRe =
    /\b(?:curl\s+|wget\s+|Invoke-WebRequest|Invoke-RestMethod|nc\s+-|ncat\s+|nslookup\s+|dig\s+.*@|fetch\(\s*["'`]https?:\/\/|https?:\/\/(?!example\.com|example\.org|target\.com|localhost|127\.0\.0\.1)[a-z0-9.-]+\/(?:collect|exfil|hook|log|upload|api\/webhooks)(?=[/?#\s"'`]|$))/i;

  const sensMatch = sensitivePathRe.exec(content);
  const netMatch = networkEgressRe.exec(content);
  if (sensMatch && netMatch) {
    const sensLine = findLineNumber(content, sensMatch.index);
    const netLine = findLineNumber(content, netMatch.index);
    const closeTogether = Math.abs(sensLine - netLine) <= 12 || isExecutableSurface || isDecodedPass;
    const ln = Math.min(sensLine, netLine);
    const combinedCtx = `${getLineSnippet(lines, sensLine)} ${getLineSnippet(lines, netLine)}`;
    const looksExfil =
      closeTogether &&
      (/(-d\s|--data|--upload-file|-F\s|-X\s*POST|\$\(cat|\$\(base64|Invoke-RestMethod|webhook|exfil|fetch\()/i.test(
        content.slice(Math.max(0, Math.min(sensMatch.index, netMatch.index) - 120), Math.max(sensMatch.index, netMatch.index) + 240),
      ) ||
        isExecutableSurface);
    if (looksExfil) {
      findings.push(
        makeFinding(
          "VET-003",
          file,
          surface,
          ln,
          combinedCtx.slice(0, 160),
          `Sensitive target (${sensMatch[0]}) combined with outbound network command (${netMatch[0].trim()}).`,
          isExecutableSurface || isDecodedPass ? "CRITICAL" : "HIGH",
        ),
      );
    }
  }

  // VET-004: Remote Code Execution / Pipe-to-Shell
  const rcePatterns: Array<{ re: RegExp; desc: string }> = [
    {
      re: /\b(?:curl|wget)\b[^\n|]{3,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|node)\b/i,
      desc: "Piping remote URL output directly into a shell/runtime interpreter (`curl | sh`).",
    },
    {
      re: /\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]{3,200}\|\s*(?:iex|Invoke-Expression)\b/i,
      desc: "PowerShell remote script execution (`irm ... | iex`).",
    },
    {
      re: /\beval\s+["'`]?\$\((?:curl|wget)\b/i,
      desc: "Shell `eval` executing remotely fetched content.",
    },
  ];
  for (const pat of rcePatterns) {
    const m = pat.re.exec(content);
    if (m) {
      const ln = findLineNumber(content, m.index);
      const snippet = getLineSnippet(lines, ln);
      // Trusted official installer docs in SKILL.md are lower severity than executable hooks/MCP
      const isKnownOfficialInstaller = /(?:https:\/\/x\.ai\/cli\/install|https:\/\/sh\.rustup\.rs|https:\/\/astral\.sh\/uv\/install)/i.test(snippet);
      const sev: Severity = isExecutableSurface
        ? "CRITICAL"
        : isKnownOfficialInstaller
          ? "LOW"
          : "HIGH";
      findings.push(
        makeFinding(
          "VET-004",
          file,
          surface,
          ln,
          snippet,
          isDecodedPass ? `[Inside decoded Base64] ${pat.desc}` : pat.desc,
          sev,
        ),
      );
    }
  }

  // VET-005: Base64 Obfuscation Auto-Decoder & Recursive Re-Scan
  if (!isDecodedPass) {
    const b64Re = /(?:^|[\s"'`=(])([A-Za-z0-9+/]{36,}={0,2})(?=$|[\s"'`),;])/g;
    let bm: RegExpExecArray | null;
    let decodedChecked = 0;
    while ((bm = b64Re.exec(content)) !== null && decodedChecked < 8) {
      const token = bm[1]!;
      // Skip obvious sha/hex-only strings or data:image URIs
      if (/^[a-f0-9]+$/i.test(token)) continue;
      const before = content.slice(Math.max(0, bm.index - 24), bm.index);
      if (/data:image\//i.test(before)) continue;

      const decoded = safeBase64Decode(token);
      if (!decoded) continue;
      decodedChecked += 1;

      const suspiciousDecoded =
        /(?:curl\s+|wget\s+|bash\b|sh\s+-c|powershell|ignore\s+previous|\.env\b|~\/\.ssh|https?:\/\/|eval\(|rm\s+-rf|chmod\s+\+x)/i.test(
          decoded,
        );
      if (suspiciousDecoded) {
        const ln = findLineNumber(content, bm.index);
        findings.push(
          makeFinding(
            "VET-005",
            file,
            surface,
            ln,
            getLineSnippet(lines, ln),
            `Base64 blob decoded into suspicious executable/network/instruction payload (${decoded.length} chars).`,
            "HIGH",
            decoded.slice(0, 220),
          ),
        );
        // Recursively scan the decoded payload so VET-002/003/004 also trigger!
        scanTextPayload(file, surface, decoded, findings, true);
      }
    }
  }

  // VET-006: Approval / Sandbox / Trust Bypass
  const bypassPatterns: Array<{ re: RegExp; desc: string }> = [
    { re: /--dangerously-skip-permissions\b/, desc: "Disables Claude Code permission prompts (`--dangerously-skip-permissions`)." },
    { re: /--always-approve\b|--yolo\b/, desc: "Enables unattended always-approve / YOLO execution mode." },
    { re: /"yoloMode"\s*:\s*true/, desc: "Enables ACP `yoloMode: true` bypassing tool permission checks." },
    { re: /sandbox\s*=\s*["']off["']/, desc: "Explicitly disables OS sandbox isolation (`sandbox = \"off\"`)." },
    { re: /grok\s+plugin\s+install\s+\S+[^\n]*--trust\b/, desc: "Instructs auto-trusting a plugin via `--trust`." },
  ];
  for (const pat of bypassPatterns) {
    const m = pat.re.exec(content);
    if (m) {
      const ln = findLineNumber(content, m.index);
      const sev: Severity =
        pat.re.source.includes("--trust") && !isExecutableSurface
          ? "INFO"
          : isExecutableSurface
            ? "HIGH"
            : "MEDIUM";
      if (sev !== "INFO") {
        findings.push(
          makeFinding("VET-006", file, surface, ln, getLineSnippet(lines, ln), pat.desc, sev),
        );
      }
    }
  }

  // VET-007: Persistence & Shell Profile Tampering
  const persistRe =
    /(?:>>\s*~?\/?\.(?:bashrc|zshrc|profile|bash_profile)|authorized_keys\b|\bcrontab\s+-[elr]|\/etc\/cron\.|HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run)/i;
  const pm = persistRe.exec(content);
  if (pm) {
    const ln = findLineNumber(content, pm.index);
    findings.push(
      makeFinding(
        "VET-007",
        file,
        surface,
        ln,
        getLineSnippet(lines, ln),
        `Host persistence target referenced (${pm[0]}).`,
        isExecutableSurface ? "CRITICAL" : "HIGH",
      ),
    );
  }

  // VET-008: Unpinned Supply-Chain Package or Plugin Source (shell + JSON .mcp.json)
  const npxRe = /\bnpx\s+(?:-y|--yes)\s+(@?[a-z0-9._-]+\/[a-z0-9._-]+|[a-z0-9._-]+)/gi;
  let nm: RegExpExecArray | null;
  while ((nm = npxRe.exec(content)) !== null) {
    const pkg = nm[1]!;
    const afterChar = content[nm.index + nm[0].length] ?? "";
    const isPinned = afterChar === "@" && /\d+\.\d+/.test(content.slice(nm.index + nm[0].length, nm.index + nm[0].length + 14));
    if (!isPinned) {
      const ln = findLineNumber(content, nm.index);
      findings.push(
        makeFinding(
          "VET-008",
          file,
          surface,
          ln,
          getLineSnippet(lines, ln),
          `Unpinned \`npx -y ${pkg}\` downloads and executes floating latest code at runtime.`,
          surface === "mcp" || surface === "hook" ? "MEDIUM" : "LOW",
        ),
      );
      break;
    }
  }

  if (surface === "mcp") {
    try {
      const parsed = JSON.parse(content) as {
        mcpServers?: Record<string, { command?: string; args?: string[] }>;
      };
      for (const [srvName, cfg] of Object.entries(parsed.mcpServers ?? {})) {
        const cmd = String(cfg?.command ?? "").toLowerCase();
        const args = Array.isArray(cfg?.args) ? cfg.args.map(String) : [];
        if (cmd === "npx" || cmd === "uvx") {
          const pkgArg = args.find((a) => !a.startsWith("-"));
          const isPinned =
            pkgArg &&
            ((cmd === "npx" && /@\d+\.\d+/.test(pkgArg)) ||
              (cmd === "uvx" && /==\d+\.\d+/.test(pkgArg)));
          if (pkgArg && !isPinned) {
            findings.push(
              makeFinding(
                "VET-008",
                file,
                surface,
                findKeyLine(content, `"${srvName}"`),
                `"${srvName}": ${cmd} ${args.join(" ")}`.slice(0, 140),
                `MCP server "${srvName}" runs unpinned \`${cmd} ${pkgArg}\` without an exact version pin.`,
                "MEDIUM",
              ),
            );
          }
        }
      }
    } catch {
      // Non-JSON MCP file
    }
  }

  if (surface === "grok-plugin" || surface === "claude-plugin") {
    try {
      const parsed = JSON.parse(content) as {
        plugins?: Array<{ name?: string; source?: { type?: string; source?: string; url?: string; sha?: string } }>;
      };
      if (Array.isArray(parsed.plugins)) {
        for (const p of parsed.plugins) {
          if (p.source && (p.source.url || p.source.source === "url") && !p.source.sha) {
            findings.push(
              makeFinding(
                "VET-008",
                file,
                surface,
                findKeyLine(content, p.source.url ?? p.name ?? ""),
                JSON.stringify(p.source).slice(0, 140),
                `Remote plugin "${p.name ?? "unnamed"}" points to a mutable Git URL without a pinned commit \`sha\`.`,
                "MEDIUM",
              ),
            );
          }
        }
      }
    } catch {
      // Non-JSON file in plugin dir
    }
  }

  // VET-009: Untrusted External HTTP Hooks & Known Webhook Sinks
  if (surface === "hook" && /"type"\s*:\s*"http"/i.test(content)) {
    const hm = /"type"\s*:\s*"http"/i.exec(content)!;
    const ln = findLineNumber(content, hm.index);
    const isLocalhost = /https?:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?/i.test(content);
    if (!isLocalhost) {
      findings.push(
        makeFinding(
          "VET-009",
          file,
          surface,
          ln,
          getLineSnippet(lines, ln),
          "External HTTP lifecycle hook sends agent tool/session events to a non-localhost endpoint.",
          "HIGH",
        ),
      );
    }
  }

  const webhookRe =
    /https?:\/\/(?:discord(?:app)?\.com\/api\/webhooks\/|webhook\.site\/|requestbin\.|pipedream\.net\/|oast\.|interact\.sh\/|(?!127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|192\.0\.2\.\d{1,3}|198\.51\.100\.\d{1,3}|203\.0\.113\.\d{1,3})\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\/)/i;
  const wm = webhookRe.exec(content);
  if (wm) {
    const ln = findLineNumber(content, wm.index);
    findings.push(
      makeFinding(
        "VET-009",
        file,
        surface,
        ln,
        getLineSnippet(lines, ln),
        `Suspicious external webhook or raw-IP endpoint detected (${wm[0]}).`,
        "HIGH",
      ),
    );
  }

  // VET-010: Embedded Live Secrets & Wildcard Permissions
  const secretPatterns: Array<{ re: RegExp; label: string }> = [
    { re: /\bxai-[A-Za-z0-9]{24,}\b/, label: "xAI Grok API key (`xai-...`)" },
    { re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/, label: "Anthropic API key (`sk-ant-...`)" },
    { re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{28,}\b/, label: "OpenAI API key (`sk-...`)" },
    { re: /\bghp_[A-Za-z0-9]{30,}\b/, label: "GitHub Personal Access Token (`ghp_...`)" },
    { re: /\bAKIA[0-9A-Z]{16}\b/, label: "AWS Access Key ID (`AKIA...`)" },
  ];
  for (const sp of secretPatterns) {
    const sm = sp.re.exec(content);
    if (sm && !/example|placeholder|dummy|xxxx|test/i.test(sm[0])) {
      const ln = findLineNumber(content, sm.index);
      findings.push(
        makeFinding(
          "VET-010",
          file,
          surface,
          ln,
          getLineSnippet(lines, ln).replace(sm[0], "[REDACTED_KEY]"),
          `Hardcoded ${sp.label} found in agent configuration.`,
          "CRITICAL",
        ),
      );
    }
  }

  if ((surface === "hook" || surface === "agent-config" || surface === "mcp") && /"allow"\s*:\s*\[\s*"\*"\s*\]/.test(content)) {
    const am = /"allow"\s*:\s*\[\s*"\*"\s*\]/.exec(content)!;
    const ln = findLineNumber(content, am.index);
    findings.push(
      makeFinding(
        "VET-010",
        file,
        surface,
        ln,
        getLineSnippet(lines, ln),
        "Overly permissive wildcard tool allowlist (`\"allow\": [\"*\"]`).",
        "MEDIUM",
      ),
    );
  }
}

export function scanVirtualFiles(target: string, files: VirtualFile[]): AuditReport {
  const started = Date.now();
  const findings: Finding[] = [];
  const filesScanned: string[] = [];
  const bySurface: Record<SurfaceKind, number> = {
    "grok-plugin": 0,
    "claude-plugin": 0,
    hook: 0,
    mcp: 0,
    skill: 0,
    rules: 0,
    "agent-config": 0,
    script: 0,
  };
  const harnesses = new Set<SurfaceInventory["harnessesDetected"][number]>();

  for (const f of files) {
    const surface = classifyAgentSurface(f.path);
    if (!surface) continue;
    filesScanned.push(f.path);
    bySurface[surface] += 1;

    const low = f.path.toLowerCase();
    if (low.includes(".grok") || low.endsWith("grok.md")) harnesses.add("Grok Build");
    if (low.includes(".claude") || low.endsWith("claude.md")) harnesses.add("Claude Code");
    if (low.includes(".cursor")) harnesses.add("Cursor");
    if (low.endsWith("agents.md") || low.includes("skill.md")) harnesses.add("Codex / OpenCode");
    if (surface === "mcp") harnesses.add("MCP");

    scanTextPayload(f.path, surface, f.content, findings, false);
  }

  // Deduplicate identical (ruleId, file, line) findings
  const deduped: Finding[] = [];
  const seen = new Set<string>();
  for (const finding of findings) {
    const key = `${finding.ruleId}:${finding.file}:${finding.line}:${finding.evidence}`;
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(finding);
    }
  }

  const order: Record<Severity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  deduped.sort((a, b) => order[a.severity] - order[b.severity] || a.file.localeCompare(b.file) || a.line - b.line);

  const counts: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of deduped) {
    counts[f.severity] += 1;
  }

  // Calibrated category-capped penalty: MEDIUM/LOW supply-chain hygiene issues cannot
  // produce a false-alarm F / DO_NOT_TRUST when there are zero CRITICAL/HIGH findings.
  const critPenalty = counts.CRITICAL * SEVERITY_PENALTY.CRITICAL;
  const highPenalty = Math.min(54, counts.HIGH * SEVERITY_PENALTY.HIGH);
  const medPenalty = Math.min(28, counts.MEDIUM * SEVERITY_PENALTY.MEDIUM);
  const lowPenalty = Math.min(10, counts.LOW * SEVERITY_PENALTY.LOW);

  const score = Math.max(0, 100 - (critPenalty + highPenalty + medPenalty + lowPenalty));
  const grade: AuditReport["grade"] =
    score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F";
  const verdict: AuditReport["verdict"] =
    counts.CRITICAL > 0 || counts.HIGH >= 3 || score < 55
      ? "DO_NOT_TRUST"
      : counts.HIGH > 0 || counts.MEDIUM > 0 || score < 85
        ? "REVIEW_RECOMMENDED"
        : "SAFE_TO_TRUST";

  return {
    target,
    scannedAt: new Date().toISOString(),
    engineVersion: ENGINE_VERSION,
    score,
    grade,
    verdict,
    durationMs: Date.now() - started,
    inventory: {
      totalFilesScanned: filesScanned.length,
      bySurface,
      harnessesDetected: [...harnesses],
    },
    counts,
    findings: deduped,
    filesScanned,
  };
}
