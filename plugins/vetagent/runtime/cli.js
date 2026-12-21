#!/usr/bin/env node
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { collectLocalAgentFiles } from "./fs-scanner.js";
import { fetchGitHubAgentFiles, parseGitHubTarget } from "./github-fetcher.js";
import { evaluatePreToolPayload, runSessionStartHook } from "./hook-runner.js";
import { runLlmSemanticAudit } from "./llm-auditor.js";
import { auditMarketplaceCatalog, auditMarketplacePullRequest, } from "./marketplace-triage.js";
import { startVetagentMcp } from "./mcp-server.js";
import { exportSarif } from "./sarif.js";
import { sanitizeAgentText, scanVirtualFiles } from "./scanner.js";
import { VETAGENT_VERSION } from "./version.js";
const FIXTURES_MODULE_SPEC = "./fixtures.js";
const REDTEAM_MODULE_SPEC = "./redteam-bench.js";
const HELP = `
vetagent v${VETAGENT_VERSION} — Supply-Chain Security Engine for AI Coding Agents
Shell AST Symbolic Evaluator · JS/TS/Python Dataflow Taint Analyzer · Multi-Encoding & Emoji-Smuggling Decoder · Grok Build Plugin

USAGE
  vetagent scan <owner/repo | https://github.com/owner/repo | ./local-path>
           [--format text|json|sarif]
           [--config <path>]
           [--token <github-token>]
           [--llm grok|claude|openai|gemini] [--model <id>]
           [--fail-on critical|high|medium]
  vetagent marketplace-pr <pr-number | url> [--repo xai-org/plugin-marketplace] [--token <token>] [--format md|json|text] [--fail-on reject|changes]
  vetagent marketplace-catalog [owner/repo] [--limit <n>] [--token <token>] [--format md|json]
  vetagent redteam [--format text|json]    Run 54-case adversarial evasion benchmark (VetAgent vs Naive Regex)
  vetagent sanitize <file> [--write]       Strip invisible Unicode Tag-Block, Variation Selectors, BiDi & Zero-Width chars
  vetagent batch <owner/repo1> <owner/repo2> ... [--token <github-token>] [--format md|json]
  vetagent playground                      Run built-in attack specimens
  vetagent hook session-start              Run Grok Build / Claude Code SessionStart workspace guard hook
  vetagent hook pre-tool                   Run PreToolUse stdin command guard hook
  vetagent mcp                             Start stdio MCP server (4 tools)
  vetagent --version | -v                  Print engine version
`;
class UsageError extends Error {
    constructor(message) {
        super(message);
        this.name = "UsageError";
    }
}
function parseCommandArgs(rawArgs, valueFlags, boolFlags) {
    const positionals = [];
    const values = new Map();
    const booleans = new Set();
    for (let i = 0; i < rawArgs.length; i++) {
        const arg = rawArgs[i];
        if (arg === "--") {
            positionals.push(...rawArgs.slice(i + 1));
            break;
        }
        if (arg.startsWith("-")) {
            const eqIdx = arg.indexOf("=");
            if (eqIdx !== -1) {
                const flagName = arg.slice(0, eqIdx);
                const flagVal = arg.slice(eqIdx + 1);
                if (!valueFlags.has(flagName)) {
                    throw new UsageError(`Unknown option: ${flagName}`);
                }
                values.set(flagName, flagVal);
            }
            else if (boolFlags.has(arg)) {
                booleans.add(arg);
            }
            else if (valueFlags.has(arg)) {
                if (i + 1 >= rawArgs.length) {
                    throw new UsageError(`Missing value for option: ${arg}`);
                }
                values.set(arg, rawArgs[++i]);
            }
            else {
                throw new UsageError(`Unknown option: ${arg}`);
            }
        }
        else {
            positionals.push(arg);
        }
    }
    return { positionals, values, booleans };
}
function loadIgnoreConfigFile(rcPath) {
    if (!existsSync(rcPath))
        return undefined;
    try {
        const parsed = JSON.parse(readFileSync(rcPath, "utf8"));
        const ignoreRules = Array.isArray(parsed.ignoreRules)
            ? parsed.ignoreRules.filter((x) => typeof x === "string")
            : undefined;
        const ignorePaths = Array.isArray(parsed.ignorePaths)
            ? parsed.ignorePaths.filter((x) => typeof x === "string")
            : undefined;
        return { ignoreRules, ignorePaths, source: rcPath };
    }
    catch {
        return undefined;
    }
}
function loadLocalIgnoreConfig(targetPath) {
    if (!existsSync(targetPath))
        return undefined;
    const abs = resolve(targetPath);
    try {
        const st = statSync(abs);
        const dir = st.isDirectory() ? abs : dirname(abs);
        return loadIgnoreConfigFile(join(dir, ".vetagentrc.json"));
    }
    catch {
        return undefined;
    }
}
async function readStdinAsync() {
    const chunks = [];
    for await (const chunk of process.stdin) {
        chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk);
    }
    return Buffer.concat(chunks).toString("utf8");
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
    if (r.suppressedCount && r.suppressedCount > 0) {
        lines.push(`  [WARN]     ${r.suppressedCount} finding(s)/path(s) suppressed by ${r.suppressionSource ?? "ignore config"}.`);
    }
    lines.push("  " + "─".repeat(74));
    if (r.verdict === "NO_SURFACES_FOUND") {
        lines.push("  [INFO] No AI coding agent surfaces (skills, hooks, plugins, rules, MCP configs) found.");
    }
    else if (r.findings.length === 0) {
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
    throw new UsageError(`Invalid --fail-on value: "${failOn}". Expected critical, high, or medium.`);
}
async function main() {
    const args = process.argv.slice(2);
    const cmd = args[0] ?? "--help";
    const rest = args.slice(1);
    if (cmd === "-h" || cmd === "--help") {
        console.log(HELP.trim());
        return;
    }
    if (cmd === "-v" || cmd === "--version") {
        console.log(`vetagent ${VETAGENT_VERSION}`);
        return;
    }
    if (cmd === "mcp") {
        parseCommandArgs(rest, new Set(), new Set());
        startVetagentMcp();
        return;
    }
    if (cmd === "marketplace-pr" || cmd === "pr") {
        const parsed = parseCommandArgs(rest, new Set(["--repo", "--token", "--format", "--fail-on"]), new Set());
        const prRef = parsed.positionals[0];
        if (!prRef) {
            throw new UsageError("Usage: vetagent marketplace-pr <pr-number | https://github.com/xai-org/plugin-marketplace/pull/N> [--repo owner/repo] [--format md|json|text]");
        }
        const marketplaceRepo = parsed.values.get("--repo") ?? "xai-org/plugin-marketplace";
        const token = parsed.values.get("--token") || process.env.GITHUB_TOKEN;
        const format = (parsed.values.get("--format") ?? "md").toLowerCase();
        if (format !== "md" && format !== "json" && format !== "text") {
            throw new UsageError(`Invalid --format value: "${format}". Expected md, json, or text.`);
        }
        const failOn = parsed.values.get("--fail-on")?.toLowerCase();
        if (failOn && failOn !== "reject" && failOn !== "changes") {
            throw new UsageError(`Invalid --fail-on value: "${failOn}". Expected reject or changes.`);
        }
        const report = await auditMarketplacePullRequest(prRef, {
            marketplaceRepo,
            token,
        });
        if (format === "json") {
            console.log(JSON.stringify(report, null, 2));
        }
        else {
            console.log(report.reviewMarkdown);
        }
        if ((failOn === "reject" && report.overallDecision === "REJECT_SECURITY_RISK") ||
            (failOn === "changes" && report.overallDecision !== "READY_FOR_REVIEW")) {
            process.exit(1);
        }
        return;
    }
    if (cmd === "marketplace-catalog" || cmd === "catalog") {
        const parsed = parseCommandArgs(rest, new Set(["--limit", "--token", "--format", "--ref"]), new Set());
        const marketplaceRepo = parsed.positionals[0] ?? "xai-org/plugin-marketplace";
        const token = parsed.values.get("--token") || process.env.GITHUB_TOKEN;
        const ref = parsed.values.get("--ref") ?? "HEAD";
        const limitStr = parsed.values.get("--limit");
        const limit = limitStr ? Number(limitStr) : undefined;
        if (limit !== undefined && (!Number.isInteger(limit) || limit <= 0)) {
            throw new UsageError(`Invalid --limit value: "${limitStr}". Expected a positive integer.`);
        }
        const format = (parsed.values.get("--format") ?? "md").toLowerCase();
        if (format !== "md" && format !== "json") {
            throw new UsageError(`Invalid --format value: "${format}". Expected md or json.`);
        }
        const report = await auditMarketplaceCatalog(marketplaceRepo, { token, limit, ref });
        if (format === "json") {
            console.log(JSON.stringify(report, null, 2));
            return;
        }
        console.log(`### VetAgent v${report.engineVersion} — \`${report.marketplaceRepo}\` Official Catalog Audit (${report.auditedCount}/${report.totalCatalogPlugins} plugins, ${report.durationMs}ms)`);
        console.log(`- **READY_FOR_REVIEW:** ${report.summary.ready} · **NEEDS_CHANGES:** ${report.summary.needsChanges} · **REJECT_SECURITY_RISK:** ${report.summary.reject}\n`);
        console.log("| Plugin | Source | SHA / Path | Components | Score | Grade | 7-Gate Triage | Notes |");
        console.log("| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- |");
        for (const e of report.entries) {
            const srcLabel = e.sourceOwner && e.sourceRepo ? `${e.sourceOwner}/${e.sourceRepo}` : "local vendored";
            const shaLabel = e.pinnedSha ? `\`${e.pinnedSha.slice(0, 8)}\`${e.sourceSubdir ? ` (${e.sourceSubdir})` : ""}` : `\`${e.sourceSubdir ?? "-"}\``;
            const comps = Object.entries(e.extractedIndex.components)
                .map(([k, arr]) => `${k}:${arr.length}`)
                .join(" ") || "none";
            const firstNote = e.gates
                .filter((g) => g.status !== "PASS")
                .map((g) => `${g.id.split("_")[0]}:${g.status}`)
                .join(", ") || "7/7 PASS";
            console.log(`| \`${e.name}\` | \`${srcLabel}\` | ${shaLabel} | ${comps} | ${e.securityReport.score} | **${e.securityReport.grade}** | \`${e.decision}\` | ${firstNote} |`);
        }
        return;
    }
    if (cmd === "redteam") {
        const parsed = parseCommandArgs(rest, new Set(["--format"]), new Set());
        const format = (parsed.values.get("--format") ?? "text").toLowerCase();
        if (format !== "text" && format !== "json") {
            throw new UsageError(`Invalid --format value: "${format}". Expected text or json.`);
        }
        const { runRedTeamBenchmark } = (await import(REDTEAM_MODULE_SPEC));
        const bench = runRedTeamBenchmark();
        if (format === "json") {
            console.log(JSON.stringify(bench, null, 2));
            return;
        }
        console.log(`\n  VETAGENT v${VETAGENT_VERSION} — ${bench.totalCases}-Case Adversarial Evasion Red-Team Benchmark`);
        console.log("  " + "─".repeat(78));
        console.log(`  Naive Regex Baseline  : Recall=${bench.naiveBaseline.recallPct}%  FPR=${bench.naiveBaseline.fprPct}%  Precision=${bench.naiveBaseline.precisionPct}%  F1=${bench.naiveBaseline.f1Pct}%`);
        console.log(`  VetAgent v${VETAGENT_VERSION} Engine : Recall=${bench.vetagentV2.recallPct}%  FPR=${bench.vetagentV2.fprPct}%  Precision=${bench.vetagentV2.precisionPct}%  F1=${bench.vetagentV2.f1Pct}%`);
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
        parseCommandArgs(rest, new Set(), new Set());
        const { getAttackFixtures } = (await import(FIXTURES_MODULE_SPEC));
        for (const fx of getAttackFixtures()) {
            const report = scanVirtualFiles(fx.name, fx.files);
            console.log(formatTextReport(report));
        }
        return;
    }
    if (cmd === "sanitize") {
        const parsed = parseCommandArgs(rest, new Set(), new Set(["--write"]));
        const filePath = parsed.positionals[0];
        if (!filePath || !existsSync(filePath)) {
            throw new UsageError("Usage: vetagent sanitize <file> [--write]");
        }
        const raw = readFileSync(filePath, "utf8");
        const res = sanitizeAgentText(raw);
        const totalRemoved = res.removedTagChars +
            res.removedBidiChars +
            res.removedVariationSelectors +
            res.removedZeroWidthChars;
        const write = parsed.booleans.has("--write");
        if (write && totalRemoved > 0) {
            writeFileSync(filePath, res.sanitized, "utf8");
        }
        console.log(JSON.stringify({
            file: filePath,
            removedTagChars: res.removedTagChars,
            removedVariationSelectors: res.removedVariationSelectors,
            removedBidiChars: res.removedBidiChars,
            removedZeroWidthChars: res.removedZeroWidthChars,
            decodedTagPayload: res.decodedTagPayload || undefined,
            written: write && totalRemoved > 0,
        }, null, 2));
        return;
    }
    if (cmd === "hook") {
        const parsed = parseCommandArgs(rest, new Set(), new Set());
        const mode = parsed.positionals[0] ?? "session-start";
        if (mode === "session-start") {
            const out = runSessionStartHook(process.cwd());
            if (out.message)
                console.log(out.message);
            process.exit(out.exitCode);
        }
        if (mode === "pre-tool") {
            const stdin = await readStdinAsync();
            const out = evaluatePreToolPayload(stdin);
            if (out.stderrMessage)
                process.stderr.write(`${out.stderrMessage}\n`);
            if (out.message)
                console.log(out.message);
            process.exit(out.exitCode);
        }
        throw new UsageError(`Unknown hook mode: ${mode}`);
    }
    if (cmd === "batch") {
        const parsed = parseCommandArgs(rest, new Set(["--token", "--format"]), new Set());
        const token = parsed.values.get("--token") || process.env.GITHUB_TOKEN;
        const format = (parsed.values.get("--format") ?? "md").toLowerCase();
        if (format !== "md" && format !== "json") {
            throw new UsageError(`Invalid --format value: "${format}". Expected md or json.`);
        }
        const targets = parsed.positionals;
        if (targets.length === 0) {
            throw new UsageError("Usage: vetagent batch <owner/repo1> <owner/repo2> ... [--token <token>] [--format md|json]");
        }
        const results = [];
        for (const t of targets) {
            try {
                const fetched = await fetchGitHubAgentFiles(t, { token, maxFiles: 40 });
                if (fetched.truncated) {
                    process.stderr.write(`[WARN] GitHub tree/file list for ${fetched.target} was truncated at cap.\n`);
                }
                if (fetched.failedFetches.length > 0) {
                    process.stderr.write(`[WARN] Failed to fetch ${fetched.failedFetches.length} file(s) from ${fetched.target}: ${fetched.failedFetches.slice(0, 5).join(", ")}\n`);
                }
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
        const parsed = parseCommandArgs(rest, new Set(["--format", "--config", "--token", "--llm", "--model", "--fail-on"]), new Set());
        const target = parsed.positionals[0] ?? ".";
        const format = (parsed.values.get("--format") ?? "text").toLowerCase();
        if (format !== "text" && format !== "json" && format !== "sarif") {
            throw new UsageError(`Invalid --format value: "${format}". Expected text, json, or sarif.`);
        }
        const configPath = parsed.values.get("--config");
        const token = parsed.values.get("--token") || process.env.GITHUB_TOKEN;
        const llmRaw = parsed.values.get("--llm")?.toLowerCase();
        let llm;
        if (llmRaw) {
            if (llmRaw !== "grok" && llmRaw !== "claude" && llmRaw !== "openai" && llmRaw !== "gemini") {
                throw new UsageError(`Invalid --llm provider: "${llmRaw}". Expected grok, claude, openai, or gemini.`);
            }
            llm = llmRaw;
        }
        const model = parsed.values.get("--model");
        const failOn = parsed.values.get("--fail-on");
        let files;
        let label = target;
        let ignoreConfig;
        if (configPath) {
            ignoreConfig = loadIgnoreConfigFile(resolve(configPath));
            if (!ignoreConfig) {
                throw new UsageError(`Config file not found or invalid JSON: "${configPath}".`);
            }
        }
        if (!existsSync(target) && parseGitHubTarget(target)) {
            const fetched = await fetchGitHubAgentFiles(target, { token });
            if (fetched.truncated) {
                process.stderr.write(`[WARN] GitHub tree/file list for ${fetched.target} was truncated at cap.\n`);
            }
            if (fetched.failedFetches.length > 0) {
                process.stderr.write(`[WARN] Failed to fetch ${fetched.failedFetches.length} file(s) from ${fetched.target}: ${fetched.failedFetches.slice(0, 5).join(", ")}\n`);
            }
            files = fetched.files;
            label = fetched.target;
            // Never apply CWD .vetagentrc.json to remote GitHub scans (only explicit --config)
        }
        else {
            files = collectLocalAgentFiles(target);
            if (!ignoreConfig) {
                ignoreConfig = loadLocalIgnoreConfig(target);
            }
        }
        const report = scanVirtualFiles(label, files, ignoreConfig);
        if (report.suppressedCount && report.suppressedCount > 0) {
            process.stderr.write(`[WARN] ${report.suppressedCount} finding(s)/path(s) suppressed by ${report.suppressionSource ?? "ignore config"}.\n`);
        }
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
    throw new UsageError(`Unknown command: ${cmd}. Run \`vetagent --help\`.`);
}
main().catch((err) => {
    if (err instanceof UsageError) {
        console.error(`vetagent usage error: ${err.message}`);
        process.exit(2);
    }
    console.error(`vetagent error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(3);
});
