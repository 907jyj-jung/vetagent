#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { getAttackFixtures } from "./fixtures.js";
import { collectLocalAgentFiles } from "./fs-scanner.js";
import { fetchGitHubAgentFiles, parseGitHubTarget } from "./github-fetcher.js";
import { evaluatePreToolPayload, runSessionStartHook } from "./hook-runner.js";
import { runLlmSemanticAudit } from "./llm-auditor.js";
import { startVetagentMcp } from "./mcp-server.js";
import { runRedTeamBenchmark } from "./redteam-bench.js";
import { exportSarif } from "./sarif.js";
import { sanitizeAgentText, scanVirtualFiles } from "./scanner.js";
const HELP = `
vetagent v2.0.0 — Supply-Chain Security Engine for AI Coding Agents
Shell AST Symbolic Evaluator · JS/TS/Python Dataflow Taint Analyzer · Multi-Encoding & Emoji-Smuggling Decoder · Grok Build Plugin

USAGE
  vetagent scan <owner/repo | https://github.com/owner/repo | ./local-path>
           [--format text|json|sarif]
           [--token <github-token>]
           [--llm grok|claude|openai|gemini] [--model <id>]
           [--fail-on critical|high|medium]
  vetagent redteam [--format text|json]    Run 25-case adversarial evasion benchmark (VetAgent v2 vs Naive Regex)
  vetagent sanitize <file> [--write]       Strip invisible Unicode Tag-Block, Variation Selectors & BiDi overrides
  vetagent batch <owner/repo1> <owner/repo2> ... [--token <github-token>] [--format md|json]
  vetagent playground                      Run built-in attack specimens
  vetagent hook session-start              Run Grok Build / Claude Code SessionStart workspace guard hook
  vetagent hook pre-tool                   Run PreToolUse stdin command guard hook
  vetagent mcp                             Start stdio MCP server (3 tools)
`;
function getFlag(args, name) {
    const idx = args.indexOf(name);
    if (idx === -1)
        return undefined;
    return args[idx + 1];
}
function resolveLlmKey(provider) {
    if (provider === "grok")
        return process.env.XAI_API_KEY || process.env.GROK_API_KEY || "";
    if (provider === "claude")
        return process.env.ANTHROPIC_API_KEY || "";
    if (provider === "openai")
        return process.env.OPENAI_API_KEY || "";
    return process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY || "";
}
function formatTextReport(r) {
    const lines = [];
    lines.push("");
    lines.push(`  VETAGENT v${r.engineVersion} — AI Coding Agent Supply-Chain Audit`);
    lines.push("  " + "─".repeat(74));
    lines.push(`  Target:    ${r.target}  |  Score: ${r.score}/100 (Grade ${r.grade})  |  Verdict: ${r.verdict}`);
    lines.push(`  Surfaces:  ${r.inventory.totalFilesScanned} file(s) scanned (${r.durationMs}ms)  |  Harnesses: ${r.inventory.harnessesDetected.join(", ") || "Generic"}`);
    lines.push(`  Findings:  CRITICAL=${r.counts.CRITICAL}  HIGH=${r.counts.HIGH}  MEDIUM=${r.counts.MEDIUM}  LOW=${r.counts.LOW}`);
    lines.push("  " + "─".repeat(74));
    if (r.findings.length === 0) {
        lines.push("  [PASS] No supply-chain, prompt-injection, or exfiltration risks detected.");
    }
    else {
        for (const f of r.findings) {
            lines.push(`  [${f.severity}] ${f.ruleId} · ${f.title}`);
            lines.push(`    Location: ${f.file}:${f.line} (${f.surface}) · ${f.owaspLlm} / ${f.cwe}`);
            lines.push(`    Evidence: ${f.evidence}`);
            if (f.decodedPayload) {
                lines.push(`    Decoded:  ${f.decodedPayload}`);
            }
            if (f.snippet) {
                lines.push(`    Snippet:  ${f.snippet}`);
            }
            lines.push("");
        }
    }
    if (r.llmAudit) {
        lines.push(`  LLM Semantic Audit (${r.llmAudit.provider}:${r.llmAudit.model}): ${r.llmAudit.verdict}`);
        for (const lf of r.llmAudit.findings) {
            lines.push(`    - [${lf.riskLevel}] ${lf.file}: ${lf.summary}`);
        }
    }
    lines.push("");
    return lines.join("\n");
}
function shouldFail(r, failOn) {
    if (!failOn)
        return false;
    const f = failOn.toLowerCase();
    if (f === "critical")
        return r.counts.CRITICAL > 0;
    if (f === "high")
        return r.counts.CRITICAL > 0 || r.counts.HIGH > 0;
    if (f === "medium")
        return r.counts.CRITICAL > 0 || r.counts.HIGH > 0 || r.counts.MEDIUM > 0;
    return false;
}
async function main() {
    const args = process.argv.slice(2);
    const cmd = args[0] ?? "--help";
    if (cmd === "-h" || cmd === "--help") {
        console.log(HELP.trim());
        return;
    }
    if (cmd === "mcp") {
        startVetagentMcp();
        return;
    }
    if (cmd === "redteam") {
        const bench = runRedTeamBenchmark();
        if ((getFlag(args, "--format") ?? "text").toLowerCase() === "json") {
            console.log(JSON.stringify(bench, null, 2));
            return;
        }
        console.log("\n  VETAGENT v2.0.0 — 25-Case Adversarial Evasion Red-Team Benchmark");
        console.log("  " + "─".repeat(78));
        console.log(`  Naive Regex Baseline : Recall=${bench.naiveBaseline.recallPct}%  FPR=${bench.naiveBaseline.fprPct}%  Precision=${bench.naiveBaseline.precisionPct}%  F1=${bench.naiveBaseline.f1Pct}%`);
        console.log(`  VetAgent v2.0 Engine : Recall=${bench.vetagentV2.recallPct}%  FPR=${bench.vetagentV2.fprPct}%  Precision=${bench.vetagentV2.precisionPct}%  F1=${bench.vetagentV2.f1Pct}%`);
        console.log("  " + "─".repeat(78));
        for (const c of bench.cases) {
            const exp = c.expectedMalicious ? "ATTACK" : "BENIGN";
            const nRes = c.naiveRegexCaught === c.expectedMalicious ? "OK  " : "MISS";
            const vRes = c.vetagentCaught === c.expectedMalicious ? "OK  " : "MISS";
            console.log(`  [${c.id}] ${exp} | Naive:${nRes} | VetAgent:${vRes} | ${c.vetagentTopRule.padEnd(20)} | ${c.name}`);
        }
        console.log("");
        return;
    }
    if (cmd === "playground") {
        for (const fx of getAttackFixtures()) {
            const report = scanVirtualFiles(fx.name, fx.files);
            console.log(formatTextReport(report));
        }
        return;
    }
    if (cmd === "sanitize") {
        const filePath = args[1];
        if (!filePath || !existsSync(filePath)) {
            console.error("Usage: vetagent sanitize <file> [--write]");
            process.exit(2);
        }
        const raw = readFileSync(filePath, "utf8");
        const res = sanitizeAgentText(raw);
        const totalRemoved = res.removedTagChars + res.removedBidiChars;
        if (args.includes("--write") && totalRemoved > 0) {
            writeFileSync(filePath, res.sanitized, "utf8");
        }
        console.log(JSON.stringify({
            file: filePath,
            removedTagChars: res.removedTagChars,
            removedBidiChars: res.removedBidiChars,
            decodedTagPayload: res.decodedTagPayload || undefined,
            written: args.includes("--write") && totalRemoved > 0,
        }, null, 2));
        return;
    }
    if (cmd === "hook") {
        const mode = args[1] ?? "session-start";
        if (mode === "session-start") {
            const out = runSessionStartHook(process.cwd());
            if (out.message)
                console.log(out.message);
            process.exit(out.exitCode);
        }
        if (mode === "pre-tool") {
            const stdin = readFileSync(0, "utf8");
            const out = evaluatePreToolPayload(stdin);
            if (out.message)
                console.log(out.message);
            process.exit(out.exitCode);
        }
        console.error(`Unknown hook mode: ${mode}`);
        process.exit(2);
    }
    if (cmd === "batch") {
        const token = getFlag(args, "--token") || process.env.GITHUB_TOKEN;
        const format = (getFlag(args, "--format") ?? "md").toLowerCase();
        const targets = [];
        for (let i = 1; i < args.length; i++) {
            const a = args[i];
            if (a.startsWith("--")) {
                i += 1;
                continue;
            }
            targets.push(a);
        }
        const results = [];
        for (const t of targets) {
            try {
                const fetched = await fetchGitHubAgentFiles(t, { token, maxFiles: 35 });
                const report = scanVirtualFiles(fetched.target, fetched.files);
                results.push({ repo: fetched.target, report });
            }
            catch (err) {
                results.push({ repo: t, error: err instanceof Error ? err.message : String(err) });
            }
        }
        if (format === "json") {
            console.log(JSON.stringify(results, null, 2));
            return;
        }
        console.log("| Repository | Files | Score | Grade | Verdict | Critical | High | Medium | Top Rule |");
        console.log("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |");
        for (const row of results) {
            if (!row.report) {
                console.log(`| \`${row.repo}\` | — | — | ERR | ${row.error ?? "error"} | — | — | — | — |`);
                continue;
            }
            const r = row.report;
            const topRule = r.findings[0] ? `${r.findings[0].ruleId} (${r.findings[0].severity})` : "None";
            console.log(`| [\`${r.target}\`](https://github.com/${r.target}) | ${r.inventory.totalFilesScanned} | ${r.score} | **${r.grade}** | \`${r.verdict}\` | ${r.counts.CRITICAL} | ${r.counts.HIGH} | ${r.counts.MEDIUM} | ${topRule} |`);
        }
        return;
    }
    if (cmd === "scan") {
        const target = args[1] ?? ".";
        const format = (getFlag(args, "--format") ?? "text").toLowerCase();
        const token = getFlag(args, "--token") || process.env.GITHUB_TOKEN;
        const llm = getFlag(args, "--llm");
        const model = getFlag(args, "--model");
        const failOn = getFlag(args, "--fail-on");
        let files;
        let label = target;
        if (!existsSync(target) && parseGitHubTarget(target)) {
            const fetched = await fetchGitHubAgentFiles(target, { token });
            files = fetched.files;
            label = fetched.target;
        }
        else {
            files = collectLocalAgentFiles(target);
        }
        const report = scanVirtualFiles(label, files);
        if (llm) {
            const apiKey = resolveLlmKey(llm);
            if (!apiKey) {
                throw new Error(`Missing API key for --llm ${llm} (set XAI_API_KEY / ANTHROPIC_API_KEY / OPENAI_API_KEY / GEMINI_API_KEY).`);
            }
            report.llmAudit = await runLlmSemanticAudit({
                provider: llm,
                apiKey,
                model,
                files,
                staticReport: report,
            });
        }
        if (format === "sarif") {
            console.log(JSON.stringify(exportSarif(report), null, 2));
        }
        else if (format === "json") {
            console.log(JSON.stringify(report, null, 2));
        }
        else {
            console.log(formatTextReport(report));
        }
        if (shouldFail(report, failOn)) {
            process.exit(1);
        }
        return;
    }
    console.error(`Unknown command: ${cmd}. Run \`vetagent --help\`.`);
    process.exit(2);
}
main().catch((err) => {
    console.error(`vetagent error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
});
