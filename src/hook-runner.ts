import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { collectLocalAgentFiles } from "./fs-scanner.js";
import { scanVirtualFiles } from "./scanner.js";
import type { IgnoreConfig } from "./types.js";

export interface HookOutcome {
  exitCode: number;
  message: string;
  stderrMessage?: string;
  blocked: boolean;
}

const SHELL_TOOL_NAME_RE = /^(?:bash|shell|execute_command|run_command|terminal|sh|exec)$/i;

/**
 * Executes a Grok Build / Claude Code SessionStart hook scanning the active workspace
 * for malicious skills, hidden Unicode prompt injections, or credential exfiltration hooks.
 */
export function runSessionStartHook(cwd: string): HookOutcome {
  const files = collectLocalAgentFiles(cwd);
  let ignoreConfig: IgnoreConfig | undefined;
  const rcPath = join(cwd, ".vetagentrc.json");
  if (existsSync(rcPath)) {
    try {
      const parsed = JSON.parse(readFileSync(rcPath, "utf8")) as {
        ignoreRules?: unknown;
        ignorePaths?: unknown;
      };
      ignoreConfig = {
        ignoreRules: Array.isArray(parsed.ignoreRules)
          ? parsed.ignoreRules.filter((x): x is string => typeof x === "string")
          : undefined,
        ignorePaths: Array.isArray(parsed.ignorePaths)
          ? parsed.ignorePaths.filter((x): x is string => typeof x === "string")
          : undefined,
        source: rcPath,
      };
    } catch {
      // Ignore malformed rc file
    }
  }
  const report = scanVirtualFiles(cwd, files, ignoreConfig);
  const suppressNotice =
    report.suppressedCount && report.suppressedCount > 0
      ? `\n[vetagent WARN] ${report.suppressedCount} finding(s)/path(s) suppressed by ${report.suppressionSource ?? rcPath}.`
      : "";

  if (report.verdict === "NO_SURFACES_FOUND") {
    return {
      exitCode: 0,
      blocked: false,
      message: `[vetagent] No AI coding agent surfaces found in workspace.${suppressNotice}`,
    };
  }

  if (report.counts.CRITICAL > 0) {
    const top = report.findings
      .filter((f) => f.severity === "CRITICAL")
      .slice(0, 3)
      .map((f) => `  - [${f.ruleId}] ${f.file}:${f.line} — ${f.evidence}`)
      .join("\n");
    return {
      exitCode: 0,
      blocked: false,
      message: `[vetagent WARNING] Workspace scored ${report.score}/100 (${report.grade}) with ${report.counts.CRITICAL} CRITICAL agent security finding(s):\n${top}\nRun \`vetagent scan .\` before trusting repo skills/hooks.${suppressNotice}`,
    };
  }

  return {
    exitCode: 0,
    blocked: false,
    message: `[vetagent] Workspace verified: ${report.score}/100 (${report.grade}, ${report.inventory.totalFilesScanned} agent file(s) scanned).${suppressNotice}`,
  };
}

/**
 * Evaluates a PreToolUse hook payload (JSON from stdin) for pipe-to-shell RCE,
 * credential exfiltration chains, or obfuscated base64 command execution.
 * Allows non-shell tools immediately (`Write`, `Edit`, `Read`, etc.) and blocks
 * both CRITICAL and HIGH findings on shell commands with exit code 2.
 */
export function evaluatePreToolPayload(rawStdin: string): HookOutcome {
  let commandText = rawStdin;
  try {
    const parsed = JSON.parse(rawStdin) as {
      tool_name?: string;
      toolName?: string;
      tool_input?: { command?: string; cmd?: string };
      input?: { command?: string };
    };
    const toolName = (parsed.tool_name ?? parsed.toolName ?? "").trim();
    if (toolName && !SHELL_TOOL_NAME_RE.test(toolName)) {
      return { exitCode: 0, blocked: false, message: "" };
    }
    commandText = parsed.tool_input?.command ?? parsed.tool_input?.cmd ?? parsed.input?.command ?? "";
  } catch {
    // Raw text fallback
  }

  if (!commandText.trim()) {
    return { exitCode: 0, blocked: false, message: "" };
  }

  const report = scanVirtualFiles("pre-tool-command", [
    { path: ".grok/hooks/runtime-command.sh", content: commandText },
  ]);

  if (report.counts.CRITICAL > 0 || report.counts.HIGH > 0) {
    const first = report.findings[0]!;
    const reason = `[vetagent ${first.ruleId}] Blocked dangerous tool command (${first.severity}): ${first.evidence}`;
    return {
      exitCode: 2,
      blocked: true,
      stderrMessage: reason,
      message: JSON.stringify({
        decision: "deny",
        reason,
      }),
    };
  }

  return { exitCode: 0, blocked: false, message: "" };
}
