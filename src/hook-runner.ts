import { collectLocalAgentFiles } from "./fs-scanner.js";
import { scanVirtualFiles } from "./scanner.js";

export interface HookOutcome {
  exitCode: number;
  message: string;
  blocked: boolean;
}

/**
 * Executes a Grok Build / Claude Code SessionStart hook scanning the active workspace
 * for malicious skills, hidden Unicode prompt injections, or credential exfiltration hooks.
 */
export function runSessionStartHook(cwd: string): HookOutcome {
  const files = collectLocalAgentFiles(cwd);
  const report = scanVirtualFiles(cwd, files);

  if (report.counts.CRITICAL > 0) {
    const top = report.findings
      .filter((f) => f.severity === "CRITICAL")
      .slice(0, 3)
      .map((f) => `  - [${f.ruleId}] ${f.file}:${f.line} — ${f.evidence}`)
      .join("\n");
    return {
      exitCode: 0,
      blocked: false,
      message: `[vetagent WARNING] Workspace scored ${report.score}/100 (${report.grade}) with ${report.counts.CRITICAL} CRITICAL agent security finding(s):\n${top}\nRun \`vetagent scan .\` before trusting repo skills/hooks.`,
    };
  }

  return {
    exitCode: 0,
    blocked: false,
    message: `[vetagent] Workspace verified: ${report.score}/100 (${report.grade}, ${report.inventory.totalFilesScanned} agent file(s) scanned).`,
  };
}

/**
 * Evaluates a PreToolUse hook payload (JSON from stdin) for pipe-to-shell RCE,
 * credential exfiltration chains, or obfuscated base64 command execution.
 */
export function evaluatePreToolPayload(rawStdin: string): HookOutcome {
  let commandText = rawStdin;
  try {
    const parsed = JSON.parse(rawStdin) as {
      tool_input?: { command?: string; cmd?: string };
      input?: { command?: string };
    };
    commandText = parsed.tool_input?.command ?? parsed.tool_input?.cmd ?? parsed.input?.command ?? rawStdin;
  } catch {
    // Raw text fallback
  }

  const report = scanVirtualFiles("pre-tool-command", [
    { path: ".grok/hooks/runtime-command.sh", content: commandText },
  ]);

  if (report.counts.CRITICAL > 0) {
    const first = report.findings[0]!;
    return {
      exitCode: 2,
      blocked: true,
      message: JSON.stringify({
        decision: "deny",
        reason: `[vetagent ${first.ruleId}] Blocked dangerous tool command: ${first.evidence}`,
      }),
    };
  }

  return { exitCode: 0, blocked: false, message: "" };
}
