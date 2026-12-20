import { createInterface } from "node:readline";
import { collectLocalAgentFiles } from "./fs-scanner.js";
import { fetchGitHubAgentFiles } from "./github-fetcher.js";
import { exportSarif } from "./sarif.js";
import { scanVirtualFiles } from "./scanner.js";
const TOOLS = [
    {
        name: "vet_github_repo",
        description: "Audit any public GitHub repository's AI coding agent skills (SKILL.md), plugins (.grok-plugin/.claude-plugin), hooks, rules (AGENTS.md/CLAUDE.md), and MCP configs before installing with --trust.",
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
        description: "Audit a single skill, hook JSON, AGENTS.md, or MCP config snippet directly from text content.",
        inputSchema: {
            type: "object",
            required: ["path", "content"],
            properties: {
                path: { type: "string" },
                content: { type: "string" },
            },
        },
    },
];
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
                serverInfo: { name: "vetagent", version: "2.0.0" },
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
                const target = String(args.path ?? ".");
                const files = collectLocalAgentFiles(target);
                const report = scanVirtualFiles(target, files);
                const out = args.sarif ? exportSarif(report) : report;
                return {
                    jsonrpc: "2.0",
                    id,
                    result: { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] },
                };
            }
            if (toolName === "vet_file_content") {
                const report = scanVirtualFiles(String(args.path ?? "SKILL.md"), [
                    { path: String(args.path ?? "SKILL.md"), content: String(args.content ?? "") },
                ]);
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
    rl.on("line", async (line) => {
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
    });
}
