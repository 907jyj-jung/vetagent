export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type SurfaceKind =
  | "grok-plugin"
  | "claude-plugin"
  | "hook"
  | "mcp"
  | "skill"
  | "rules"
  | "agent-config"
  | "script";

export interface VirtualFile {
  path: string;
  content: string;
  surface?: SurfaceKind;
}

export interface IgnoreConfig {
  ignoreRules?: string[];
  ignorePaths?: string[];
  source?: string;
}

export interface RuleDefinition {
  id: string;
  title: string;
  severity: Severity;
  category:
    | "unicode-smuggling"
    | "prompt-injection"
    | "credential-exfiltration"
    | "remote-code-execution"
    | "obfuscation"
    | "permission-bypass"
    | "persistence"
    | "supply-chain"
    | "untrusted-network"
    | "secret-exposure"
    | "shell-evasion"
    | "taint-flow";
  owaspLlm: string;
  cwe: string;
  description: string;
  remediation: string;
}

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  category: RuleDefinition["category"];
  owaspLlm: string;
  cwe: string;
  file: string;
  surface: SurfaceKind;
  line: number;
  snippet: string;
  evidence: string;
  decodedPayload?: string;
  remediation: string;
}

export interface SurfaceInventory {
  totalFilesScanned: number;
  bySurface: Record<SurfaceKind, number>;
  harnessesDetected: Array<"Grok Build" | "Claude Code" | "Cursor" | "Codex / OpenCode" | "MCP">;
}

export interface AuditReport {
  target: string;
  scannedAt: string;
  engineVersion: string;
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F" | "N/A";
  verdict: "SAFE_TO_TRUST" | "REVIEW_RECOMMENDED" | "DO_NOT_TRUST" | "NO_SURFACES_FOUND";
  durationMs: number;
  inventory: SurfaceInventory;
  counts: Record<Severity, number>;
  findings: Finding[];
  filesScanned: string[];
  suppressedCount?: number;
  suppressionSource?: string;
  llmAudit?: LlmSemanticAuditResult;
}

export type LlmProvider = "grok" | "claude" | "openai" | "gemini";

export interface LlmSemanticFinding {
  file: string;
  riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "SAFE";
  summary: string;
  suspiciousExcerpt?: string;
  rationale: string;
}

export interface LlmSemanticAuditResult {
  provider: string;
  model: string;
  filesAnalyzed: number;
  verdict: "MALICIOUS" | "SUSPICIOUS" | "BENIGN";
  findings: LlmSemanticFinding[];
}
