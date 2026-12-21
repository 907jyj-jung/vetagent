import { existsSync, realpathSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { createInterface } from "node:readline";
import { collectLocalAgentFiles } from "./fs-scanner.js";
import { fetchGitHubAgentFiles } from "./github-fetcher.js";
import { auditMarketplacePullRequest } from "./marketplace-triage.js";
import { exportSarif } from "./sarif.js";
import { scanVirtualFiles } from "./scanner.js";
import { VETAGENT_VERSION } from "./version.js";
const MAX_CONTENT_BYTES = 500_000;
const MAX_LOCAL_FILES = 120;
const TOOLS = [
    {
        name: "vet_github_repo",
        description: "Audit any public or private GitHub repository's AI coding agent skills (SKILL.md), plugins (.grok-plugin/.claude-plugin), hooks, rules (AGENTS.md/CLAUDE.md), and MCP configs before installing with --trust.",
        inputSchema: {
            type: "object",
            required: ["repo"],
            properties: {
                repo: { type: "string", description: "GitHub owner/repo or full URL" },
                token: { type: "string", description: "Optional GitHub token" },
            },
        },
    },
    {
        name: "vet_local_repo",
        description: "Audit a local directory or workspace for hidden Unicode prompt smuggling, prompt injection comments, credential exfiltration, malicious hooks, and unpinned MCP servers.",
        inputSchema: {
            type: "object",
            required: ["path"],
            properties: {
                path: { type: "string" },
                sarif: { type: "boolean" },
            },
        },
    },
    {
        name: "vet_file_content",
        description: "Audit a single skill, hook JSON, AGENTS.md, package.json, or MCP config snippet directly from text content.",
        inputSchema: {
            type: "object",
            required: ["path", "content"],
            properties: {
                path: { type: "string" },
                content: { type: "string" },
            },
        },
    },
    {
        name: "vet_marketplace_pr",
        description: "Audit an xai-org/plugin-marketplace (or fork) pull request against all 7 CONTRIBUTING.md compliance gates (40-hex SHA pinning, plugin-index.json parity, org ownership legitimacy, Grok Build CTA keyword/domain scoping, lifecycle RCE, secret exfiltration, and Unicode/prompt-injection checks).",
        inputSchema: {
            type: "object",
            required: ["pr"],
            properties: {
                pr: {
                    type: "string",
                    description: "PR number (e.g. '2876'), '#2876', or full GitHub pull URL",
                },
                marketplaceRepo: {
                    type: "string",
                    description: "Defaults to 'xai-org/plugin-marketplace'",
                },
                token: {
                    type: "string",
                    description: "Optional GitHub token",
                },
            },
        },
    },
];
function canonicalizePath(rawPath) {
    const abs = resolve(rawPath);
    try {
        return existsSync(abs) ? realpathSync(abs) : abs;
    }
    catch {
        return abs;
    }
}
function validateLocalTarget(rawPath) {
    if (rawPath.includes("\0")) {
        throw new Error("Invalid path: null byte not allowed.");
    }
    const absTarget = canonicalizePath(rawPath);
    const allowedRoot = process.env.VETAGENT_MCP_ROOT;
    if (allowedRoot) {
        const absRoot = canonicalizePath(allowedRoot);
        const rel = relative(absRoot, absTarget);
        if (isAbsolute(rel) || rel === ".." || rel.startsWith(`..${sep}`) || rel.startsWith("../")) {
            throw new Error(`Access denied: target "${rawPath}" escapes VETAGENT_MCP_ROOT.`);
        }
    }
    return absTarget;
}
export async function handleVetagentMcp(req) {
    const { id, method, params } = req;
    if (method === "notifications/initialized" || method === "notifications/cancelled")
        return null;
    if (method === "initialize") {
        return {
            jsonrpc: "2.0",
            id,
            result: {
                protocolVersion: "2024-11-05",
                capabilities: { tools: { listChanged: false } },
                serverInfo: { name: "vetagent", version: VETAGENT_VERSION },
            },
        };
    }
    if (method === "ping")
        return { jsonrpc: "2.0", id, result: {} };
    if (method === "tools/list")
        return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
    if (method === "tools/call") {
        const toolName = String(params?.name ?? "");
        const args = (params?.arguments ?? {});
        try {
            if (toolName === "vet_github_repo") {
                const fetched = await fetchGitHubAgentFiles(String(args.repo ?? ""), {
                    token: typeof args.token === "string" ? args.token : process.env.GITHUB_TOKEN,
                });
                const report = scanVirtualFiles(fetched.target, fetched.files);
                return {
                    jsonrpc: "2.0",
                    id,
                    result: { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] },
                };
            }
            if (toolName === "vet_local_repo") {
                const rawTarget = String(args.path ?? ".");
                const safeTarget = validateLocalTarget(rawTarget);
                const files = collectLocalAgentFiles(safeTarget, MAX_LOCAL_FILES);
                const report = scanVirtualFiles(rawTarget, files);
                const out = args.sarif ? exportSarif(report) : report;
                return {
                    jsonrpc: "2.0",
                    id,
                    result: { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] },
                };
            }
            if (toolName === "vet_file_content") {
                const content = String(args.content ?? "");
                if (Buffer.byteLength(content, "utf8") > MAX_CONTENT_BYTES) {
                    throw new Error(`Content exceeds maximum allowed size (${MAX_CONTENT_BYTES} bytes).`);
                }
                const filePath = String(args.path ?? "SKILL.md");
                const report = scanVirtualFiles(filePath, [{ path: filePath, content }]);
                return {
                    jsonrpc: "2.0",
                    id,
                    result: { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] },
                };
            }
            if (toolName === "vet_marketplace_pr") {
                const pr = String(args.pr ?? "").trim();
                if (!pr) {
                    throw new Error("Missing required argument `pr`.");
                }
                const marketplaceRepo = typeof args.marketplaceRepo === "string" && args.marketplaceRepo.trim()
                    ? args.marketplaceRepo.trim()
                    : "xai-org/plugin-marketplace";
                const report = await auditMarketplacePullRequest(pr, {
                    marketplaceRepo,
                    token: typeof args.token === "string" ? args.token : process.env.GITHUB_TOKEN,
                });
                return {
                    jsonrpc: "2.0",
                    id,
                    result: { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] },
                };
            }
            return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } };
        }
        catch (err) {
            return {
                jsonrpc: "2.0",
                id,
                result: {
                    isError: true,
                    content: [{ type: "text", text: `vetagent error: ${err instanceof Error ? err.message : String(err)}` }],
                },
            };
        }
    }
    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
}
export function startVetagentMcp() {
    const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
    const processLine = async (line) => {
        const trimmed = line.trim();
        if (!trimmed)
            return;
        let req;
        try {
            req = JSON.parse(trimmed);
        }
        catch {
            process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })}\n`);
            return;
        }
        const resp = await handleVetagentMcp(req);
        if (resp)
            process.stdout.write(`${JSON.stringify(resp)}\n`);
    };
    rl.on("line", (line) => {
        void processLine(line).catch((err) => {
            const msg = err instanceof Error ? err.message : String(err);
            process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32603, message: `Internal error: ${msg}` } })}\n`);
        });
    });
}
