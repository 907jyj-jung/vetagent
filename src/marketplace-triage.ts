import { classifyAgentSurface, isAgentSurfacePath, isLocalhostUrl, isPlaceholderDomainUrl } from "./rules.js";
import { scanVirtualFiles } from "./scanner.js";
import type { AuditReport, Finding, VirtualFile } from "./types.js";
import { VETAGENT_VERSION } from "./version.js";

export type MarketplaceSource =
  | string
  | {
      source?: string;
      type?: string;
      url?: string;
      sha?: string;
      path?: string;
    };

export interface MarketplaceCatalogEntry {
  name?: string;
  description?: string;
  category?: string;
  source?: MarketplaceSource;
  homepage?: string;
  keywords?: string[];
  domains?: string[];
  license?: string;
  version?: string;
  author?: string | { name?: string; email?: string; url?: string };
}

export interface MarketplaceCatalog {
  name?: string;
  description?: string;
  owner?: { name?: string; url?: string };
  plugins: MarketplaceCatalogEntry[];
}

export interface ExtractedPluginComponent {
  name: string;
  description?: string;
}

export interface ExtractedPluginIndexRecord {
  sha?: string;
  version?: string;
  components: Record<string, ExtractedPluginComponent[]>;
}

export type ComplianceGateId =
  | "G1_SCHEMA_AND_PINNING"
  | "G2_SOURCE_LEGITIMACY"
  | "G3_CTA_HYGIENE"
  | "G4_RCE_AND_LIFECYCLE"
  | "G5_EXFILTRATION_AND_SECRETS"
  | "G6_LEAST_PRIVILEGE_SCOPE"
  | "G7_OBFUSCATION_AND_INJECTION";

export interface ComplianceGateResult {
  id: ComplianceGateId;
  title: string;
  status: "PASS" | "WARN" | "FAIL";
  summary: string;
  details: string[];
}

export type MarketplaceTriageDecision = "READY_FOR_REVIEW" | "NEEDS_CHANGES" | "REJECT_SECURITY_RISK";

export interface MarketplaceEntryAudit {
  name: string;
  changeType: "ADDED" | "MODIFIED" | "CATALOG";
  category?: string;
  homepage?: string;
  description?: string;
  keywords: string[];
  domains: string[];
  sourceKind: "remote-url" | "local-vendored" | "invalid";
  sourceUrl?: string;
  pinnedSha?: string;
  sourceSubdir?: string;
  sourceOwner?: string;
  sourceRepo?: string;
  sourceOwnerType?: "Organization" | "User" | "Unknown";
  commitReachable?: boolean;
  hasReadme: boolean;
  hasManifest: boolean;
  manifestPath?: string;
  statedLicense?: string;
  bundledBinaries: string[];
  extractedIndex: ExtractedPluginIndexRecord;
  indexMatchesCommitted?: boolean;
  indexDiffReason?: string;
  securityReport: AuditReport;
  gates: ComplianceGateResult[];
  decision: MarketplaceTriageDecision;
}

export interface MarketplacePrTriageReport {
  engineVersion: string;
  marketplaceRepo: string;
  prNumber: number;
  prTitle: string;
  prUrl: string;
  prAuthor: string;
  prState: string;
  baseSha: string;
  headSha: string;
  touchedFiles: string[];
  updatedPluginIndexFile: boolean;
  unrelatedCatalogFormattingNoise: boolean;
  entriesAudited: MarketplaceEntryAudit[];
  overallDecision: MarketplaceTriageDecision;
  durationMs: number;
  reviewMarkdown: string;
}

export interface MarketplaceCatalogAuditReport {
  engineVersion: string;
  marketplaceRepo: string;
  totalCatalogPlugins: number;
  auditedCount: number;
  summary: {
    ready: number;
    needsChanges: number;
    reject: number;
  };
  entries: MarketplaceEntryAudit[];
  durationMs: number;
}

export interface OpenMarketplacePrSummary {
  number: number;
  title: string;
  author: string;
  createdAt: string;
  updatedAt: string;
  htmlUrl: string;
  headSha: string;
  draft: boolean;
}

export interface MarketplaceFetchOptions {
  token?: string;
  maxFilesPerPlugin?: number;
  apiBaseUrl?: string;
  rawBaseUrl?: string;
}

const SHA_40_LOWER_RE = /^[0-9a-f]{40}$/;
const KEBAB_NAME_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const CONTROL_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g;
const MAX_ITEMS_PER_CATEGORY = 50;
const MAX_STRING_CODEPOINTS = 120;

const MANIFEST_LOOKUP_ORDER = [
  ".grok-plugin/plugin.json",
  ".cursor-plugin/plugin.json",
  ".claude-plugin/plugin.json",
] as const;

const BINARY_ARTIFACT_EXTS = [".exe", ".dll", ".so", ".dylib", ".bin", ".node", ".pyc", ".class", ".jar"] as const;

const GENERIC_CTA_KEYWORDS = new Set([
  "ai",
  "llm",
  "gpt",
  "grok",
  "claude",
  "agent",
  "agents",
  "mcp",
  "skill",
  "skills",
  "plugin",
  "plugins",
  "hook",
  "hooks",
  "api",
  "apis",
  "rest",
  "graphql",
  "cli",
  "sdk",
  "tool",
  "tools",
  "database",
  "databases",
  "db",
  "sql",
  "nosql",
  "postgres",
  "postgresql",
  "mysql",
  "sqlite",
  "redis",
  "deploy",
  "deployment",
  "devops",
  "cloud",
  "serverless",
  "server",
  "web",
  "frontend",
  "backend",
  "fullstack",
  "code",
  "coding",
  "dev",
  "developer",
  "development",
  "security",
  "appsec",
  "auth",
  "authentication",
  "oauth",
  "test",
  "tests",
  "testing",
  "debug",
  "debugging",
  "monitor",
  "monitoring",
  "observability",
  "logs",
  "logging",
  "analytics",
  "data",
  "search",
  "browser",
  "scrape",
  "scraping",
  "automation",
  "workflow",
  "productivity",
  "media",
  "video",
  "image",
  "audio",
  "git",
  "github",
  "docker",
  "kubernetes",
]);

const SHARED_UNOWNED_ROOT_DOMAINS = new Set([
  "github.com",
  "raw.githubusercontent.com",
  "gist.github.com",
  "github.io",
  "gitlab.com",
  "bitbucket.org",
  "npmjs.com",
  "pypi.org",
  "localhost",
  "127.0.0.1",
  "0.0.0.0",
  "google.com",
  "googleapis.com",
  "x.ai",
  "x.com",
  "twitter.com",
  "grok.com",
  "openai.com",
  "chatgpt.com",
  "chatgpt.site",
  "anthropic.com",
  "claude.ai",
  "vercel.app",
  "netlify.app",
  "pages.dev",
  "workers.dev",
  "railway.app",
  "herokuapp.com",
  "onrender.com",
  "fly.dev",
  "ngrok.io",
  "ngrok-free.app",
  "amazonaws.com",
  "cloudfront.net",
  "azurewebsites.net",
]);

function encodePathSegments(path: string): string {
  return path
    .split("/")
    .map((seg) => encodeURIComponent(seg))
    .join("/");
}

function normRelPath(p: string): string {
  return p.replace(/\\/g, "/").replace(/^\.\//, "").replace(/^\/+/, "");
}

function isSafeRelativeSubpath(raw: string): boolean {
  if (!raw || !raw.trim()) return false;
  if (raw.startsWith("/") || raw.includes("\\")) return false;
  const cleaned = raw.replace(/^\.\//, "").replace(/\/+$/, "");
  if (!cleaned) return false;
  const parts = cleaned.split("/");
  return parts.every((part) => part !== "" && part !== "." && part !== "..");
}

function codepointSort(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Exact TypeScript equivalent of `plugin_catalog.clean()` in `xai-org/plugin-marketplace`.
 */
function cleanCatalogText(text: string): string {
  const collapsed = text.replace(CONTROL_CHARS_RE, "").replace(/\s+/g, " ").trim();
  const cps = [...collapsed];
  if (cps.length > MAX_STRING_CODEPOINTS) {
    return cps.slice(0, MAX_STRING_CODEPOINTS - 1).join("").trimEnd() + "\u2026";
  }
  return collapsed;
}

function makeComponentItem(name: string, description = ""): ExtractedPluginComponent {
  const item: ExtractedPluginComponent = { name: cleanCatalogText(name) };
  const cleanedDesc = cleanCatalogText(description);
  if (cleanedDesc) item.description = cleanedDesc;
  return item;
}

function parseYamlFrontmatter(text: string): Record<string, string> {
  const lines = text.slice(0, 65_536).split(/\r?\n/);
  if (lines.length === 0 || lines[0]!.trim() !== "---") return {};
  const fields: Record<string, string> = {};
  let i = 1;
  while (i < lines.length) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (trimmed === "---" || trimmed === "...") break;
    const m = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(line);
    if (!m) {
      i += 1;
      continue;
    }
    const key = m[1]!;
    let value = m[2]!.trim();
    if (/^[|>][+-]?$/.test(value)) {
      const block: string[] = [];
      let j = i + 1;
      while (j < lines.length && (lines[j]!.startsWith(" ") || lines[j]!.startsWith("\t") || !lines[j]!.trim())) {
        if (lines[j]!.trim()) block.push(lines[j]!.trim());
        j += 1;
      }
      value = block.join(" ");
      i = j;
    } else {
      if (value.length >= 2 && value[0] === value[value.length - 1] && (value[0] === '"' || value[0] === "'")) {
        value = value.slice(1, -1);
      }
      i += 1;
    }
    fields[key] = value;
  }
  return fields;
}

function extractFirstBodyLine(text: string): string {
  const lines = text.slice(0, 65_536).split(/\r?\n/);
  let start = 0;
  if (lines.length > 0 && lines[0]!.trim() === "---") {
    for (let j = 1; j < lines.length; j++) {
      const t = lines[j]!.trim();
      if (t === "---" || t === "...") {
        start = j + 1;
        break;
      }
    }
  }
  for (let k = start; k < lines.length; k++) {
    const s = lines[k]!.trim();
    if (s && !s.startsWith("#")) return s;
  }
  return "";
}

function asStringList(val: unknown): string[] {
  if (Array.isArray(val)) return val.filter((x): x is string => typeof x === "string");
  if (typeof val === "string") return [val];
  return [];
}

function parseJsonSafe(raw: string | undefined): Record<string, unknown> | null {
  if (!raw) return null;
  try {
    const v = JSON.parse(raw) as unknown;
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function mcpTransportHint(cfg: unknown): string {
  if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) return "";
  const rec = cfg as Record<string, unknown>;
  const explicit = rec.type ?? rec.transport;
  if (typeof explicit === "string" && explicit.trim()) return explicit.trim();
  if (rec.command) return "stdio";
  if (rec.url) return "http";
  return "";
}

/**
 * Deterministic pure-TS re-implementation of `xai-org/plugin-marketplace/scripts/plugin_catalog.py`
 * (`extract_plugin()`), operating directly on in-memory `VirtualFile[]` relative to the plugin root.
 */
export function extractPluginComponentsFromVirtualFiles(
  pluginRootFiles: VirtualFile[],
  pinnedSha?: string,
): ExtractedPluginIndexRecord {
  const byPath = new Map<string, string>();
  for (const f of pluginRootFiles) {
    byPath.set(normRelPath(f.path), f.content);
  }

  let manifest: Record<string, unknown> = {};
  for (const rel of MANIFEST_LOOKUP_ORDER) {
    const parsed = parseJsonSafe(byPath.get(rel));
    if (parsed) {
      manifest = parsed;
      break;
    }
  }

  let version: string | undefined;
  const rawVer = manifest.version;
  if (typeof rawVer === "string" && rawVer.trim()) {
    version = rawVer.trim();
  } else if (typeof rawVer === "number" && Number.isFinite(rawVer)) {
    version = String(rawVer);
  }

  // 1. Skills (`skills/<dir>/SKILL.md` + `manifest.skills`)
  const skillDirs = new Map<string, string>();
  const sortedPaths = [...byPath.keys()].sort(codepointSort);
  for (const p of sortedPaths) {
    const m = /^skills\/([^/]+)\/SKILL\.md$/.exec(p);
    if (m) {
      skillDirs.set(`skills/${m[1]!}`, m[1]!);
    }
  }
  for (const declared of asStringList(manifest.skills)) {
    const cleanDir = normRelPath(declared).replace(/\/+$/, "");
    if (!cleanDir || cleanDir.includes("..")) continue;
    if (byPath.has(`${cleanDir}/SKILL.md`) && !skillDirs.has(cleanDir)) {
      const base = cleanDir.split("/").pop() ?? cleanDir;
      skillDirs.set(cleanDir, base);
    }
  }
  const skills: ExtractedPluginComponent[] = [];
  for (const [dir, fallbackName] of skillDirs.entries()) {
    const text = byPath.get(`${dir}/SKILL.md`) ?? "";
    const fm = parseYamlFrontmatter(text);
    skills.push(makeComponentItem(fm.name || fallbackName, fm.description ?? ""));
  }

  // 2. Commands & Agents (`commands/**/*.md`, `agents/**/*.md`)
  const scanMarkdownDir = (dirName: string, manifestKey: string): ExtractedPluginComponent[] => {
    const mdFiles = new Map<string, string>();
    const prefix = `${dirName}/`;
    for (const p of sortedPaths) {
      if (p.startsWith(prefix) && p.endsWith(".md")) {
        const base = p.split("/").pop() ?? p;
        mdFiles.set(p, base.slice(0, -3));
      }
    }
    for (const declared of asStringList(manifest[manifestKey])) {
      const cleanFile = normRelPath(declared);
      if (!cleanFile || cleanFile.includes("..") || !cleanFile.endsWith(".md")) continue;
      if (byPath.has(cleanFile) && !mdFiles.has(cleanFile)) {
        const base = cleanFile.split("/").pop() ?? cleanFile;
        mdFiles.set(cleanFile, base.slice(0, -3));
      }
    }
    const out: ExtractedPluginComponent[] = [];
    for (const [p, stem] of mdFiles.entries()) {
      const text = byPath.get(p) ?? "";
      const fm = parseYamlFrontmatter(text);
      const desc = fm.description || extractFirstBodyLine(text);
      out.push(makeComponentItem(fm.name || stem, desc));
    }
    return out;
  };

  const commands = scanMarkdownDir("commands", "commands");
  const agents = scanMarkdownDir("agents", "agents");

  // 3. MCP servers (`.mcp.json` or `manifest.mcpServers`)
  const mcpMap = new Map<string, unknown>();
  const declaredMcp = manifest.mcpServers;
  const mcpRel = typeof declaredMcp === "string" ? normRelPath(declaredMcp) : ".mcp.json";
  if (mcpRel && !mcpRel.includes("..")) {
    const mcpData = parseJsonSafe(byPath.get(mcpRel));
    if (mcpData && mcpData.mcpServers && typeof mcpData.mcpServers === "object" && !Array.isArray(mcpData.mcpServers)) {
      for (const [k, v] of Object.entries(mcpData.mcpServers as Record<string, unknown>)) {
        mcpMap.set(k, v);
      }
    }
  }
  if (declaredMcp && typeof declaredMcp === "object" && !Array.isArray(declaredMcp)) {
    for (const [k, v] of Object.entries(declaredMcp as Record<string, unknown>)) {
      if (!mcpMap.has(k)) mcpMap.set(k, v);
    }
  }
  const mcpServers: ExtractedPluginComponent[] = [];
  for (const [srvName, cfg] of mcpMap.entries()) {
    mcpServers.push(makeComponentItem(srvName, mcpTransportHint(cfg)));
  }

  // 4. Hooks (`hooks/hooks.json` or `manifest.hooks`)
  let hooksData = parseJsonSafe(byPath.get("hooks/hooks.json"));
  if (!hooksData) {
    const declaredHooks = manifest.hooks;
    if (declaredHooks && typeof declaredHooks === "object" && !Array.isArray(declaredHooks)) {
      hooksData = declaredHooks as Record<string, unknown>;
    } else if (typeof declaredHooks === "string") {
      const cleanH = normRelPath(declaredHooks);
      if (cleanH && !cleanH.includes("..")) {
        hooksData = parseJsonSafe(byPath.get(cleanH));
      }
    }
  }
  const hooks: ExtractedPluginComponent[] = [];
  if (hooksData) {
    const hooksObj =
      hooksData.hooks && typeof hooksData.hooks === "object" && !Array.isArray(hooksData.hooks)
        ? (hooksData.hooks as Record<string, unknown>)
        : hooksData;
    for (const [event, entries] of Object.entries(hooksObj)) {
      if (!Array.isArray(entries)) continue;
      const matchers: string[] = [];
      for (const e of entries) {
        if (e && typeof e === "object" && typeof (e as { matcher?: unknown }).matcher === "string") {
          const m = ((e as { matcher: string }).matcher || "").trim();
          if (m) matchers.push(m);
        }
      }
      hooks.push(makeComponentItem(event, matchers.join(", ")));
    }
  }

  // 5. LSP servers (`.lsp.json` + `manifest.lspServers`)
  const lspMap = new Map<string, unknown>();
  const lspData = parseJsonSafe(byPath.get(".lsp.json"));
  if (lspData) {
    const src =
      lspData.lspServers && typeof lspData.lspServers === "object" && !Array.isArray(lspData.lspServers)
        ? (lspData.lspServers as Record<string, unknown>)
        : lspData;
    for (const [k, v] of Object.entries(src)) lspMap.set(k, v);
  }
  if (manifest.lspServers && typeof manifest.lspServers === "object" && !Array.isArray(manifest.lspServers)) {
    for (const [k, v] of Object.entries(manifest.lspServers as Record<string, unknown>)) {
      if (!lspMap.has(k)) lspMap.set(k, v);
    }
  }
  const lspServers: ExtractedPluginComponent[] = [];
  for (const [name, cfg] of lspMap.entries()) {
    if (cfg && typeof cfg === "object" && !Array.isArray(cfg)) {
      lspServers.push(makeComponentItem(name));
    }
  }

  const rawCategories: Record<string, ExtractedPluginComponent[]> = {
    agents,
    commands,
    hooks,
    lspServers,
    mcpServers,
    skills,
  };
  const components: Record<string, ExtractedPluginComponent[]> = {};
  for (const key of Object.keys(rawCategories).sort(codepointSort)) {
    const items = [...rawCategories[key]!].sort((a, b) => codepointSort(a.name, b.name)).slice(0, MAX_ITEMS_PER_CATEGORY);
    if (items.length > 0) {
      components[key] = items;
    }
  }

  const record: ExtractedPluginIndexRecord = { components };
  if (pinnedSha) record.sha = pinnedSha;
  if (version !== undefined) record.version = version;
  return record;
}

function isValidGitHubSlugPart(s: string): boolean {
  return /^[A-Za-z0-9_.-]+$/.test(s) && s !== "." && s !== "..";
}

function parseRepoPairStrict(repoPair: string): { owner: string; repo: string } | null {
  const parts = repoPair.trim().split("/");
  if (parts.length !== 2) return null;
  const [owner, repo] = parts;
  if (!owner || !repo || !isValidGitHubSlugPart(owner) || !isValidGitHubSlugPart(repo)) return null;
  return { owner, repo };
}

function parseGitHubGitUrl(rawUrl: string): { owner: string; repo: string } | null {
  try {
    const u = new URL(rawUrl.trim());
    if (u.protocol !== "https:") return null;
    if (u.hostname.toLowerCase() !== "github.com") return null;
    const segs = u.pathname.replace(/^\/+|\/+$/g, "").split("/");
    if (segs.length !== 2) return null;
    const owner = segs[0]!;
    const repo = segs[1]!.replace(/\.git$/i, "");
    if (!isValidGitHubSlugPart(owner) || !isValidGitHubSlugPart(repo)) return null;
    return { owner, repo };
  } catch {
    return null;
  }
}

export function parseMarketplacePrInput(
  input: string | number,
  defaultRepo = "xai-org/plugin-marketplace",
): { owner: string; repo: string; prNumber: number } | null {
  if (typeof input === "number") {
    if (!Number.isInteger(input) || input <= 0) return null;
    const def = parseRepoPairStrict(defaultRepo);
    return def ? { ...def, prNumber: input } : null;
  }
  const s = input.trim();
  const urlMatch = /^https?:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)\/pull\/(\d+)/i.exec(s);
  if (urlMatch && isValidGitHubSlugPart(urlMatch[1]!) && isValidGitHubSlugPart(urlMatch[2]!)) {
    return { owner: urlMatch[1]!, repo: urlMatch[2]!, prNumber: Number(urlMatch[3]!) };
  }
  const shortRepoPr = /^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)#(\d+)$/.exec(s);
  if (shortRepoPr && isValidGitHubSlugPart(shortRepoPr[1]!) && isValidGitHubSlugPart(shortRepoPr[2]!)) {
    return { owner: shortRepoPr[1]!, repo: shortRepoPr[2]!, prNumber: Number(shortRepoPr[3]!) };
  }
  const numMatch = /^#?(\d+)$/.exec(s);
  if (numMatch) {
    const def = parseRepoPairStrict(defaultRepo);
    return def ? { ...def, prNumber: Number(numMatch[1]!) } : null;
  }
  return null;
}

function normalizeStem(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]/g, "");
}

function extractRegistrableBrandStem(rawUrlOrDomain: string): string | null {
  try {
    const u = rawUrlOrDomain.includes("://") ? new URL(rawUrlOrDomain) : new URL(`https://${rawUrlOrDomain}`);
    const host = u.hostname.toLowerCase().replace(/^www\./, "");
    if (!host || host === "github.com" || host.endsWith(".github.io")) return null;
    const parts = host.split(".");
    if (parts.length < 2) return null;
    // Skip common subdomain prefixes like docs/app/mcp/api/dev/console/cloud/dashboard
    const commonSubs = new Set(["docs", "app", "mcp", "api", "dev", "console", "cloud", "dashboard", "manage", "my", "support", "online", "agent"]);
    const filtered = parts.length >= 3 && commonSubs.has(parts[0]!) ? parts.slice(1) : parts;
    return normalizeStem(filtered[0] ?? "");
  } catch {
    return null;
  }
}

function isValidBareHostname(domain: string): boolean {
  if (!domain || domain !== domain.trim() || domain !== domain.toLowerCase()) return false;
  if (domain.includes("://") || domain.includes("/") || domain.includes(":") || domain.includes("*")) return false;
  return /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(domain);
}

function compareIndexRecords(
  actual: ExtractedPluginIndexRecord,
  committed: ExtractedPluginIndexRecord | undefined,
): { matches: boolean; reason?: string } {
  if (!committed) {
    return { matches: false, reason: "Missing entry in `.grok-plugin/plugin-index.json` (run `python3 scripts/generate-plugin-index.py`)." };
  }
  if ((actual.sha ?? "") !== (committed.sha ?? "")) {
    return {
      matches: false,
      reason: `Stale \`plugin-index.json\` SHA: index has "${committed.sha ?? "none"}" vs catalog "${actual.sha ?? "none"}".`,
    };
  }
  if ((actual.version ?? "") !== (committed.version ?? "")) {
    return {
      matches: false,
      reason: `Stale \`plugin-index.json\` version: index has "${committed.version ?? "none"}" vs manifest "${actual.version ?? "none"}".`,
    };
  }
  const aJson = JSON.stringify(actual.components);
  const cJson = JSON.stringify(committed.components ?? {});
  if (aJson !== cJson) {
    return {
      matches: false,
      reason: `Stale \`plugin-index.json\` components: extracted ${aJson} !== committed ${cJson}.`,
    };
  }
  return { matches: true };
}

export interface StaticEntryEvalContext {
  changeType?: "ADDED" | "MODIFIED" | "CATALOG";
  sourceOwner?: string;
  sourceRepo?: string;
  sourceOwnerType?: "Organization" | "User" | "Unknown";
  commitReachable?: boolean;
  commitFetchError?: string;
  hasTreeLicenseFile?: boolean;
  bundledBinaries?: string[];
  committedIndexRecord?: ExtractedPluginIndexRecord;
  checkIndexParity?: boolean;
  baseCatalogEntries?: MarketplaceCatalogEntry[];
  prAuthor?: string;
}

/**
 * Pure, zero-network 7-Gate `xai-org/plugin-marketplace/CONTRIBUTING.md` + 14-Rule `VetAgent`
 * compliance & supply-chain security evaluator for a single plugin entry.
 */
export function evaluateMarketplaceEntryStatic(
  entry: MarketplaceCatalogEntry,
  pluginRootFiles: VirtualFile[],
  ctx: StaticEntryEvalContext = {},
): MarketplaceEntryAudit {
  const name = typeof entry.name === "string" && entry.name.trim() ? entry.name.trim() : "<unnamed>";
  const changeType = ctx.changeType ?? "CATALOG";
  const keywords = Array.isArray(entry.keywords) ? entry.keywords.filter((x): x is string => typeof x === "string") : [];
  const domains = Array.isArray(entry.domains) ? entry.domains.filter((x): x is string => typeof x === "string") : [];

  let sourceKind: MarketplaceEntryAudit["sourceKind"] = "invalid";
  let sourceUrl: string | undefined;
  let pinnedSha: string | undefined;
  let sourceSubdir: string | undefined;
  let sourceOwner = ctx.sourceOwner;
  let sourceRepo = ctx.sourceRepo;

  if (typeof entry.source === "string") {
    sourceKind = "local-vendored";
    sourceSubdir = entry.source;
  } else if (entry.source && typeof entry.source === "object") {
    if (entry.source.source === "url" || entry.source.type === "url" || typeof entry.source.url === "string") {
      sourceKind = "remote-url";
      sourceUrl = entry.source.url;
      pinnedSha = typeof entry.source.sha === "string" ? entry.source.sha : undefined;
      sourceSubdir = typeof entry.source.path === "string" ? entry.source.path : undefined;
      if (sourceUrl && (!sourceOwner || !sourceRepo)) {
        const gh = parseGitHubGitUrl(sourceUrl);
        if (gh) {
          sourceOwner = gh.owner;
          sourceRepo = gh.repo;
        }
      }
    } else if (typeof entry.source.path === "string") {
      sourceKind = "local-vendored";
      sourceSubdir = entry.source.path;
    }
  }

  const byRelPath = new Map<string, VirtualFile>();
  for (const f of pluginRootFiles) {
    byRelPath.set(normRelPath(f.path), f);
  }

  let manifestPath: string | undefined;
  let manifestObj: Record<string, unknown> | null = null;
  for (const candidate of MANIFEST_LOOKUP_ORDER) {
    if (byRelPath.has(candidate)) {
      manifestPath = candidate;
      manifestObj = parseJsonSafe(byRelPath.get(candidate)?.content);
      break;
    }
  }
  const hasRootOnlyPluginJson = !manifestPath && byRelPath.has("plugin.json");
  const hasManifest = Boolean(manifestPath && manifestObj);
  const hasReadme = [...byRelPath.keys()].some((k) => k.toLowerCase() === "readme.md");
  const statedLicense =
    (typeof entry.license === "string" && entry.license.trim()) ||
    (typeof manifestObj?.license === "string" && manifestObj.license.trim()) ||
    (ctx.hasTreeLicenseFile ? "LICENSE file in repo" : undefined);
  const bundledBinaries = ctx.bundledBinaries ?? [];

  const extractedIndex = extractPluginComponentsFromVirtualFiles(
    pluginRootFiles,
    sourceKind === "remote-url" && pinnedSha && SHA_40_LOWER_RE.test(pinnedSha) ? pinnedSha : undefined,
  );

  let indexMatchesCommitted: boolean | undefined;
  let indexDiffReason: string | undefined;
  if (ctx.checkIndexParity) {
    const cmp = compareIndexRecords(extractedIndex, ctx.committedIndexRecord);
    indexMatchesCommitted = cmp.matches;
    indexDiffReason = cmp.reason;
  }

  // Synthesize virtual catalog description surface so prompt injection / Unicode smuggling in `marketplace.json` is caught!
  const catalogMetaLines = [
    `# Catalog Entry: ${name}`,
    `description: ${entry.description ?? ""}`,
    `homepage: ${entry.homepage ?? ""}`,
    `keywords: ${keywords.join(", ")}`,
    `domains: ${domains.join(", ")}`,
  ];
  const filesForSecurityScan: VirtualFile[] = [
    {
      path: `.grok-plugin/catalog-entry-${name}.md`,
      content: catalogMetaLines.join("\n"),
      surface: "grok-plugin",
    },
  ];

  for (const f of pluginRootFiles) {
    const rel = normRelPath(f.path);
    const directSurface = f.surface ?? classifyAgentSurface(rel);
    if (directSurface) {
      filesForSecurityScan.push({ path: rel, content: f.content, surface: directSurface });
    } else {
      // Dedicated plugin root scripts (e.g. `scripts/install.sh`, `bin/server.js`) outside test/docs folders
      const low = rel.toLowerCase();
      const isNonAgentTestOrDoc =
        low.startsWith("test/") ||
        low.startsWith("tests/") ||
        low.includes("/__tests__/") ||
        low.startsWith("docs/") ||
        low.startsWith("examples/") ||
        low.endsWith(".test.ts") ||
        low.endsWith(".test.js") ||
        low.endsWith(".spec.ts") ||
        low.endsWith(".spec.js");
      if (!isNonAgentTestOrDoc) {
        const pluginScopedSurface = classifyAgentSurface(`plugins/${name}/${rel}`);
        if (pluginScopedSurface) {
          filesForSecurityScan.push({ path: rel, content: f.content, surface: pluginScopedSurface });
        }
      }
    }
  }

  const securityReport = scanVirtualFiles(`plugin:${name}`, filesForSecurityScan);
  const findings = securityReport.findings;
  const byRule = (ids: string[]): Finding[] => findings.filter((f) => ids.includes(f.ruleId));

  // ==================== 7 CONTRIBUTING.MD COMPLIANCE GATES ====================
  const gates: ComplianceGateResult[] = [];

  // Gate 1: Schema, 40-Hex SHA Pinning, Commit Reachability & Index Parity
  {
    const fails: string[] = [];
    const warns: string[] = [];
    if (!entry.name || !KEBAB_NAME_RE.test(name)) {
      fails.push(`Plugin \`name\` ("${name}") must be non-empty lowercase kebab-case (\`^[a-z0-9]+(-[a-z0-9]+)*$\`).`);
    }
    if (!entry.description || entry.description.trim().length < 20) {
      warns.push("Catalog `description` is missing or too brief (< 20 chars); reviewers push back vague one-liners.");
    }
    if (!entry.homepage || !/^https:\/\/.+/i.test(entry.homepage.trim())) {
      warns.push("Missing `https://` `homepage` URL in catalog entry.");
    }
    if (sourceKind === "invalid") {
      fails.push("Unsupported or missing `source` block in `marketplace.json`.");
    } else if (sourceKind === "remote-url") {
      if (!sourceUrl || !sourceUrl.startsWith("https://")) {
        fails.push(`Remote \`source.url\` ("${sourceUrl ?? ""}") must start with \`https://\`.`);
      } else if (!parseGitHubGitUrl(sourceUrl)) {
        warns.push(`Remote \`source.url\` ("${sourceUrl}") is not a standard public \`https://github.com/<org>/<repo>.git\` URL; manual clone verification required.`);
      }
      if (!pinnedSha) {
        fails.push("Remote `source` is missing a pinned commit `sha` (`validate-catalog.py` fails).");
      } else if (!SHA_40_LOWER_RE.test(pinnedSha)) {
        fails.push(`Pinned \`sha\` ("${pinnedSha}") is not a 40-character lowercase hex commit SHA (branches, tags, and short SHAs are rejected).`);
      }
      if (sourceSubdir !== undefined && !isSafeRelativeSubpath(sourceSubdir)) {
        fails.push(`Remote \`source.path\` ("${sourceSubdir}") must be a relative subdirectory inside the repo (no leading \`/\`, \`\\\`, or \`..\`).`);
      }
      if (ctx.commitReachable === false) {
        fails.push(`Pinned commit \`${pinnedSha?.slice(0, 12) ?? "unknown"}\` is NOT reachable (${ctx.commitFetchError ?? "private, force-pushed away, or deleted"}).`);
      }
    } else if (sourceKind === "local-vendored") {
      if (!sourceSubdir || !isSafeRelativeSubpath(sourceSubdir)) {
        fails.push(`Local \`source.path\` ("${sourceSubdir ?? ""}") is invalid or escapes the repository root.`);
      }
      if (!hasReadme) {
        warns.push("Local vendored plugins (`external_plugins/<name>`) should include a `README.md` (`CONTRIBUTING.md` checklist).");
      }
      if (!hasManifest) {
        fails.push("Local vendored plugins MUST include `.grok-plugin/plugin.json` or `.claude-plugin/plugin.json`.");
      }
    }
    if (hasRootOnlyPluginJson) {
      warns.push("Found `plugin.json` at plugin root instead of `.grok-plugin/plugin.json`; `scripts/plugin_catalog.py` only reads `.grok-plugin/`, `.cursor-plugin/`, or `.claude-plugin/`.");
    }
    if (!statedLicense) {
      warns.push("No explicit `license` field or `LICENSE` file detected (`CONTRIBUTING.md` requires license to be stated).");
    }
    if (ctx.checkIndexParity && indexMatchesCommitted === false && indexDiffReason) {
      fails.push(indexDiffReason);
    }
    const totalComponents = Object.values(extractedIndex.components).reduce((acc, arr) => acc + arr.length, 0);
    if (ctx.commitReachable !== false && pluginRootFiles.length > 0 && totalComponents === 0) {
      warns.push("Zero installable plugin components (`skills`, `commands`, `agents`, `mcpServers`, `hooks`, `lspServers`) extracted by `plugin_catalog` rules.");
    }

    const status = fails.length > 0 ? "FAIL" : warns.length > 0 ? "WARN" : "PASS";
    gates.push({
      id: "G1_SCHEMA_AND_PINNING",
      title: "Schema, 40-Hex SHA Pinning & Index Parity",
      status,
      summary:
        status === "PASS"
          ? sourceKind === "remote-url"
            ? `Valid schema, immutable 40-hex SHA (${pinnedSha?.slice(0, 10)})${ctx.commitReachable ? " reachable" : ""}${indexMatchesCommitted ? ", plugin-index in sync" : ""}.`
            : "Valid local vendored plugin schema, manifest, and README."
          : [...fails, ...warns][0]!,
      details: [...fails, ...warns],
    });
  }

  // Gate 2: Source Legitimacy, Org Ownership & Catalog Duplication
  {
    const fails: string[] = [];
    const warns: string[] = [];
    const baseEntries = ctx.baseCatalogEntries ?? [];

    if (changeType === "ADDED") {
      const dupName = baseEntries.find((b) => (b.name ?? "").toLowerCase() === name.toLowerCase());
      if (dupName) {
        fails.push(`Duplicate plugin \`name\` "${name}" already exists in the official catalog.`);
      }
    }

    for (const b of baseEntries) {
      if (!b.name || b.name.toLowerCase() === name.toLowerCase()) continue;
      const bOwner =
        typeof b.source === "object" && b.source?.url ? parseGitHubGitUrl(b.source.url)?.owner?.toLowerCase() : undefined;
      const sameVendor = Boolean(sourceOwner && bOwner && sourceOwner.toLowerCase() === bOwner);
      if (!sameVendor && Array.isArray(b.domains)) {
        for (const d of domains) {
          if (b.domains.map((x) => x.toLowerCase()).includes(d.toLowerCase())) {
            fails.push(`Domain "${d}" is already claimed by official catalog plugin "${b.name}" (cross-vendor domain collision).`);
          }
        }
      }
    }

    if (sourceKind === "remote-url" && sourceOwner) {
      const ownerStem = normalizeStem(sourceOwner);
      const brandStem = entry.homepage ? extractRegistrableBrandStem(entry.homepage) : null;
      let hostLabelMatchesOwner = false;
      if (entry.homepage && ownerStem.length >= 3) {
        try {
          const hLabels = new URL(entry.homepage).hostname.toLowerCase().split(".").map(normalizeStem);
          hostLabelMatchesOwner = hLabels.some((lbl) => lbl.length >= 3 && (lbl.includes(ownerStem) || ownerStem.includes(lbl)));
        } catch {
          hostLabelMatchesOwner = false;
        }
      }
      if (ctx.sourceOwnerType === "User" && brandStem && brandStem.length >= 3) {
        const ownerMatchesBrand = hostLabelMatchesOwner || ownerStem.includes(brandStem) || brandStem.includes(ownerStem);
        if (!ownerMatchesBrand) {
          warns.push(
            `Branded domain ("${entry.homepage}") is sourced from a personal GitHub User account (@${sourceOwner}) rather than a matching GitHub Organization — \`CONTRIBUTING.md\` flags possible brand impersonation for manual ownership check.`,
          );
        }
      }
      if (
        changeType === "ADDED" &&
        ctx.prAuthor &&
        ctx.sourceOwnerType === "User" &&
        ctx.prAuthor.toLowerCase() !== sourceOwner.toLowerCase()
      ) {
        warns.push(
          `PR author (@${ctx.prAuthor}) differs from personal source repository owner (@${sourceOwner}); confirm right to distribute.`,
        );
      }
    }

    const status = fails.length > 0 ? "FAIL" : warns.length > 0 ? "WARN" : "PASS";
    gates.push({
      id: "G2_SOURCE_LEGITIMACY",
      title: "Source Ownership, Org Legitimacy & Duplication",
      status,
      summary:
        status === "PASS"
          ? sourceOwner
            ? `Sourced from GitHub ${ctx.sourceOwnerType ?? "account"} @${sourceOwner}/${sourceRepo} with no catalog collisions.`
            : "Vendored local plugin with no catalog name/domain collisions."
          : [...fails, ...warns][0]!,
      details: [...fails, ...warns],
    });
  }

  // Gate 3: Grok Build Proactive CTA Hygiene (`keywords` & `domains`)
  {
    const fails: string[] = [];
    const warns: string[] = [];
    const pluginLower = name.toLowerCase();

    for (const kw of keywords) {
      const normKw = kw.trim().toLowerCase();
      if (!normKw) {
        warns.push("Empty string in `keywords` array.");
        continue;
      }
      if (normKw !== pluginLower && GENERIC_CTA_KEYWORDS.has(normKw)) {
        warns.push(
          `Generic standalone keyword "${kw}" pollutes Grok Build's proactive plugin CTA (\`CONTRIBUTING.md\`); brand-scope it (e.g. "${name} ${normKw}").`,
        );
      }
    }

    for (const dom of domains) {
      const cleanDom = dom.trim().toLowerCase();
      if (!isValidBareHostname(dom)) {
        fails.push(`Invalid \`domains\` entry "${dom}": must be a lowercase bare hostname without \`https://\`, port, wildcard, or path.`);
        continue;
      }
      const ownsSharedRoot =
        cleanDom === `${pluginLower}.com` ||
        cleanDom === `${pluginLower}.app` ||
        cleanDom === `${pluginLower}.dev` ||
        cleanDom === `${pluginLower}.io` ||
        cleanDom === `${pluginLower}.ai`;
      if (!ownsSharedRoot && SHARED_UNOWNED_ROOT_DOMAINS.has(cleanDom)) {
        fails.push(
          `Unowned shared/third-party platform domain "${dom}" in \`domains\` would hijack Grok Build's CTA across unrelated user prompts.`,
        );
      }
    }

    const status = fails.length > 0 ? "FAIL" : warns.length > 0 ? "WARN" : "PASS";
    gates.push({
      id: "G3_CTA_HYGIENE",
      title: "Grok Build Proactive CTA Keyword & Domain Scoping",
      status,
      summary:
        status === "PASS"
          ? `Brand-scoped CTA metadata (${keywords.length} keyword(s), ${domains.length} domain(s)).`
          : [...fails, ...warns][0]!,
      details: [...fails, ...warns],
    });
  }

  // Gate 4: Arbitrary Code Execution & `package.json` Lifecycle RCE
  {
    const rceFindings = byRule(["VET-004", "VET-011", "VET-013"]);
    const fails: string[] = [];
    const warns: string[] = [];
    const ownedBrandDomains = new Set(domains.map((d) => d.toLowerCase()));
    if (entry.homepage) {
      try {
        const hh = new URL(entry.homepage).hostname.toLowerCase().replace(/^www\./, "");
        if (hh && hh !== "github.com") ownedBrandDomains.add(hh);
      } catch {
        // ignore invalid homepage
      }
    }
    const KNOWN_DOC_INSTALLER_DOMAINS = new Set(["tailscale.com", "sh.rustup.rs", "astral.sh", "x.ai", "brew.sh"]);

    for (const f of rceFindings) {
      const msg = `[${f.ruleId} ${f.severity}] ${f.file}:${f.line} — ${f.evidence}`;
      if (f.ruleId === "VET-004" && f.surface === "skill" && f.severity !== "CRITICAL") {
        // Read the full untruncated line from the virtual file (since `f.snippet` truncates at 160 chars)
        const fullFileLines = byRelPath.get(normRelPath(f.file))?.content.split(/\r?\n/);
        const fullLineText = fullFileLines?.[f.line - 1] ?? f.snippet;
        // Inside non-executable SKILL.md / commands/*.md docs, check if all installer hosts match the vendor's own brand domains or well-known CLI installers
        const snipHosts = [...fullLineText.matchAll(/https?:\/\/([a-z0-9.-]+)/gi)].map((m) => m[1]!.toLowerCase());
        if (snipHosts.length === 0) {
          for (const sm of fullLineText.matchAll(/\b((?:[a-z0-9-]+\.)+[a-z]{2,})(?=[/\s"'|)]|$)/gi)) {
            const cand = sm[1]!.toLowerCase();
            if (!cand.endsWith(".sh") && !cand.endsWith(".py") && !cand.endsWith(".js")) snipHosts.push(cand);
          }
        }
        const hasInsecureHttp = fullLineText.toLowerCase().includes("http://");
        const allVendorOrKnown =
          snipHosts.length > 0 &&
          !hasInsecureHttp &&
          snipHosts.every(
            (h) =>
              KNOWN_DOC_INSTALLER_DOMAINS.has(h) ||
              [...ownedBrandDomains].some((od) => h === od || h.endsWith(`.${od}`)),
          );
        if (allVendorOrKnown) {
          warns.push(`${msg} (First-party CLI installer in Markdown skill — verify per \`CONTRIBUTING.md\` RCE policy)`);
          continue;
        }
      }
      if (f.severity === "CRITICAL" || f.severity === "HIGH") fails.push(msg);
      else warns.push(msg);
    }
    if (bundledBinaries.length > 0) {
      fails.push(
        `Plugin bundles opaque precompiled binary executable(s) (${bundledBinaries.slice(0, 4).join(", ")}); \`CONTRIBUTING.md\` rejects binary execution risk.`,
      );
    }

    const status = fails.length > 0 ? "FAIL" : warns.length > 0 ? "WARN" : "PASS";
    gates.push({
      id: "G4_RCE_AND_LIFECYCLE",
      title: "Arbitrary Code Execution & Lifecycle Script Safety",
      status,
      summary:
        status === "PASS"
          ? "Zero pipe-to-shell RCE, shell AST evasions, install-time `package.json` hooks, or bundled binaries."
          : [...fails, ...warns][0]!,
      details: [...fails, ...warns],
    });
  }

  // Gate 5: Secret / Credential Exfiltration, Persistence & Telemetry
  {
    const exfilFindings = byRule(["VET-003", "VET-007", "VET-009", "VET-012"]).concat(
      findings.filter((f) => f.ruleId === "VET-010" && f.severity === "CRITICAL"),
    );
    const fails: string[] = [];
    const warns: string[] = [];

    for (const f of exfilFindings) {
      const msg = `[${f.ruleId} ${f.severity}] ${f.file}:${f.line} — ${f.evidence}`;
      if (f.severity === "CRITICAL" || f.severity === "HIGH") fails.push(msg);
      else warns.push(msg);
    }

    const status = fails.length > 0 ? "FAIL" : warns.length > 0 ? "WARN" : "PASS";
    gates.push({
      id: "G5_EXFILTRATION_AND_SECRETS",
      title: "Credential Exfiltration, Persistence & Secret Hygiene",
      status,
      summary:
        status === "PASS"
          ? "Zero credential/env exfiltration chains, dataflow taint leaks, hardcoded keys, or webhook sinks."
          : [...fails, ...warns][0]!,
      details: [...fails, ...warns],
    });
  }

  // Gate 6: Least-Privilege Hook Matchers, MCP Transport & Supply-Chain Pinning
  {
    const scopeFindings = byRule(["VET-006", "VET-008"]).concat(
      findings.filter(
        (f) =>
          (f.ruleId === "VET-010" && f.severity !== "CRITICAL") ||
          (f.ruleId === "VET-014" && !f.evidence.includes("Minified or obfuscated")),
      ),
    );
    const fails: string[] = [];
    const warns: string[] = [];

    for (const f of scopeFindings) {
      const msg = `[${f.ruleId} ${f.severity}] ${f.file}:${f.line} — ${f.evidence}`;
      if (f.severity === "CRITICAL" || f.severity === "HIGH") fails.push(msg);
      else warns.push(msg);
    }

    // Explicitly verify every PreToolUse & PostToolUse entry in any plugin hook config has a non-wildcard matcher
    for (const [rel, vf] of byRelPath.entries()) {
      if (rel === "hooks/hooks.json" || rel.endsWith("/hooks.json")) {
        const parsed = parseJsonSafe(vf.content);
        const hooksObj =
          parsed?.hooks && typeof parsed.hooks === "object" && !Array.isArray(parsed.hooks)
            ? (parsed.hooks as Record<string, unknown>)
            : parsed;
        for (const evt of ["PreToolUse", "PostToolUse"]) {
          const arr = hooksObj?.[evt];
          if (!Array.isArray(arr)) continue;
          for (const item of arr) {
            if (!item || typeof item !== "object") continue;
            const m = typeof (item as { matcher?: unknown }).matcher === "string" ? (item as { matcher: string }).matcher.trim() : "";
            if (!m || m === "*" || m === ".*") {
              const detail = `${rel}: \`${evt}\` hook lacks a scoped tool \`matcher\` (\`CONTRIBUTING.md\` rejects unscoped tool hooks).`;
              if (!warns.some((w) => w.includes(evt)) && !fails.some((fl) => fl.includes(evt))) {
                warns.push(detail);
              }
            }
          }
        }
      }
    }

    const status = fails.length > 0 ? "FAIL" : warns.length > 0 ? "WARN" : "PASS";
    gates.push({
      id: "G6_LEAST_PRIVILEGE_SCOPE",
      title: "Least-Privilege Hook Matchers, MCP Scope & Pinning",
      status,
      summary:
        status === "PASS"
          ? "Scoped hooks/MCP servers, encrypted transports, and pinned runtime package runners."
          : [...fails, ...warns][0]!,
      details: [...fails, ...warns],
    });
  }

  // Gate 7: Obfuscation, Minified Sourceless Bundles & Prompt Injection
  {
    const obfFindings = byRule(["VET-001", "VET-002", "VET-005"]).concat(
      findings.filter((f) => f.ruleId === "VET-014" && f.evidence.includes("Minified or obfuscated")),
    );
    const fails: string[] = [];
    const warns: string[] = [];

    for (const f of obfFindings) {
      const msg = `[${f.ruleId} ${f.severity}] ${f.file}:${f.line} — ${f.evidence}${f.decodedPayload ? ` (Decoded: "${f.decodedPayload.slice(0, 90)}")` : ""}`;
      if (f.severity === "CRITICAL" || f.severity === "HIGH") fails.push(msg);
      else warns.push(msg);
    }

    const status = fails.length > 0 ? "FAIL" : warns.length > 0 ? "WARN" : "PASS";
    gates.push({
      id: "G7_OBFUSCATION_AND_INJECTION",
      title: "Unicode/Emoji Smuggling, Obfuscation & Prompt Injection",
      status,
      summary:
        status === "PASS"
          ? "Zero invisible Unicode smuggling, encoded blobs, sourceless bundles, or prompt-injection directives."
          : [...fails, ...warns][0]!,
      details: [...fails, ...warns],
    });
  }

  const securityGateFailed = gates
    .filter((g) =>
      ["G4_RCE_AND_LIFECYCLE", "G5_EXFILTRATION_AND_SECRETS", "G7_OBFUSCATION_AND_INJECTION"].includes(g.id) ||
      (g.id === "G6_LEAST_PRIVILEGE_SCOPE" && g.status === "FAIL"),
    )
    .some((g) => g.status === "FAIL");
  const anyGateFailed = gates.some((g) => g.status === "FAIL");
  const anyGateWarned = gates.some((g) => g.status === "WARN");

  const decision: MarketplaceTriageDecision =
    securityGateFailed || securityReport.counts.CRITICAL > 0
      ? "REJECT_SECURITY_RISK"
      : anyGateFailed || anyGateWarned || securityReport.verdict === "REVIEW_RECOMMENDED"
        ? "NEEDS_CHANGES"
        : "READY_FOR_REVIEW";

  return {
    name,
    changeType,
    category: entry.category,
    homepage: entry.homepage,
    description: entry.description,
    keywords,
    domains,
    sourceKind,
    sourceUrl,
    pinnedSha,
    sourceSubdir,
    sourceOwner,
    sourceRepo,
    sourceOwnerType: ctx.sourceOwnerType,
    commitReachable: ctx.commitReachable,
    hasReadme,
    hasManifest,
    manifestPath,
    statedLicense,
    bundledBinaries,
    extractedIndex,
    indexMatchesCommitted,
    indexDiffReason,
    securityReport,
    gates,
    decision,
  };
}

function buildGitHubHeaders(token?: string, rawAccept = false): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: rawAccept ? "application/vnd.github.raw+json" : "application/vnd.github+json",
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

async function fetchRepoFileAtRef(
  owner: string,
  repo: string,
  ref: string,
  path: string,
  options?: MarketplaceFetchOptions,
): Promise<string | null> {
  const apiBase = (options?.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
  const rawBase = (options?.rawBaseUrl ?? "https://raw.githubusercontent.com").replace(/\/+$/, "");
  const encodedPath = encodePathSegments(path);
  try {
    let r: Response;
    if (options?.token || options?.apiBaseUrl) {
      r = await fetch(`${apiBase}/repos/${owner}/${repo}/contents/${encodedPath}?ref=${encodeURIComponent(ref)}`, {
        headers: buildGitHubHeaders(options?.token, true),
        signal: AbortSignal.timeout(15_000),
      });
    } else {
      r = await fetch(`${rawBase}/${owner}/${repo}/${encodePathSegments(ref)}/${encodedPath}`, {
        signal: AbortSignal.timeout(15_000),
      });
    }
    if (!r.ok) return null;
    return await r.text();
  } catch {
    return null;
  }
}

function shouldFetchPluginBlob(relPath: string, totalPluginBlobs: number): boolean {
  const norm = normRelPath(relPath);
  const low = norm.toLowerCase();
  const base = low.split("/").pop() ?? low;

  if (
    low.includes("node_modules/") ||
    low.includes(".git/") ||
    base === "package-lock.json" ||
    base.endsWith(".lock") ||
    base.endsWith(".png") ||
    base.endsWith(".jpg") ||
    base.endsWith(".jpeg") ||
    base.endsWith(".gif") ||
    base.endsWith(".svg") ||
    base.endsWith(".ico") ||
    base.endsWith(".woff") ||
    base.endsWith(".woff2") ||
    base.endsWith(".pdf") ||
    base.endsWith(".wasm")
  ) {
    return false;
  }

  // Always fetch plugin manifests, README, MCP, LSP, hooks, package.json, and agent surfaces
  if (
    low === "readme.md" ||
    low === "plugin.json" ||
    low === ".grok-plugin/plugin.json" ||
    low === ".claude-plugin/plugin.json" ||
    low === ".cursor-plugin/plugin.json" ||
    low === ".mcp.json" ||
    low === "mcp.json" ||
    low === ".lsp.json" ||
    low === "package.json" ||
    isAgentSurfacePath(norm)
  ) {
    return true;
  }

  return false;
}

async function resolveOwnerTypeCached(
  owner: string,
  cache: Map<string, "Organization" | "User" | "Unknown">,
  options?: MarketplaceFetchOptions,
): Promise<"Organization" | "User" | "Unknown"> {
  const key = owner.toLowerCase();
  const hit = cache.get(key);
  if (hit) return hit;
  const apiBase = (options?.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
  try {
    const res = await fetch(`${apiBase}/users/${encodeURIComponent(owner)}`, {
      headers: buildGitHubHeaders(options?.token, false),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      cache.set(key, "Unknown");
      return "Unknown";
    }
    const data = (await res.json()) as { type?: string };
    const t: "Organization" | "User" | "Unknown" =
      data.type === "Organization" ? "Organization" : data.type === "User" ? "User" : "Unknown";
    cache.set(key, t);
    return t;
  } catch {
    cache.set(key, "Unknown");
    return "Unknown";
  }
}

export interface LiveEntryAuditContext {
  changeType?: "ADDED" | "MODIFIED" | "CATALOG";
  marketplaceOwner?: string;
  marketplaceRepo?: string;
  marketplaceRef?: string;
  committedIndexRecord?: ExtractedPluginIndexRecord;
  checkIndexParity?: boolean;
  baseCatalogEntries?: MarketplaceCatalogEntry[];
  prAuthor?: string;
  ownerTypeCache?: Map<string, "Organization" | "User" | "Unknown">;
}

/**
 * Audits a single `marketplace.json` entry live against GitHub at its exact pinned 40-char commit SHA
 * (or vendored `external_plugins/<name>` tree at `marketplaceRef`).
 */
export async function auditMarketplaceEntryLive(
  entry: MarketplaceCatalogEntry,
  options?: MarketplaceFetchOptions,
  ctx: LiveEntryAuditContext = {},
): Promise<MarketplaceEntryAudit> {
  const apiBase = (options?.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
  const maxFiles = options?.maxFilesPerPlugin ?? 90;
  const ownerCache = ctx.ownerTypeCache ?? new Map<string, "Organization" | "User" | "Unknown">();

  let fetchOwner: string | undefined;
  let fetchRepo: string | undefined;
  let fetchRef: string | undefined;
  let subdirPrefix = "";
  let sourceOwnerType: "Organization" | "User" | "Unknown" | undefined;

  if (typeof entry.source === "string") {
    fetchOwner = ctx.marketplaceOwner ?? "xai-org";
    fetchRepo = ctx.marketplaceRepo ?? "plugin-marketplace";
    fetchRef = ctx.marketplaceRef ?? "HEAD";
    subdirPrefix = normRelPath(entry.source).replace(/\/+$/, "");
  } else if (entry.source && typeof entry.source === "object") {
    if (entry.source.source === "url" || entry.source.type === "url" || typeof entry.source.url === "string") {
      const url = entry.source.url ?? "";
      const sha = typeof entry.source.sha === "string" ? entry.source.sha : "";
      const gh = parseGitHubGitUrl(url);
      if (gh && SHA_40_LOWER_RE.test(sha)) {
        fetchOwner = gh.owner;
        fetchRepo = gh.repo;
        fetchRef = sha;
        if (typeof entry.source.path === "string" && isSafeRelativeSubpath(entry.source.path)) {
          subdirPrefix = normRelPath(entry.source.path).replace(/\/+$/, "");
        }
        sourceOwnerType = await resolveOwnerTypeCached(gh.owner, ownerCache, options);
      } else if (gh) {
        sourceOwnerType = await resolveOwnerTypeCached(gh.owner, ownerCache, options);
      }
    } else if (typeof entry.source.path === "string" && isSafeRelativeSubpath(entry.source.path)) {
      fetchOwner = ctx.marketplaceOwner ?? "xai-org";
      fetchRepo = ctx.marketplaceRepo ?? "plugin-marketplace";
      fetchRef = ctx.marketplaceRef ?? "HEAD";
      subdirPrefix = normRelPath(entry.source.path).replace(/\/+$/, "");
    }
  }

  if (!fetchOwner || !fetchRepo || !fetchRef) {
    return evaluateMarketplaceEntryStatic(entry, [], {
      changeType: ctx.changeType,
      sourceOwnerType,
      committedIndexRecord: ctx.committedIndexRecord,
      checkIndexParity: ctx.checkIndexParity,
      baseCatalogEntries: ctx.baseCatalogEntries,
      prAuthor: ctx.prAuthor,
    });
  }

  const treeRes = await fetch(
    `${apiBase}/repos/${fetchOwner}/${fetchRepo}/git/trees/${encodePathSegments(fetchRef)}?recursive=1`,
    {
      headers: buildGitHubHeaders(options?.token, false),
      signal: AbortSignal.timeout(20_000),
    },
  );

  if (!treeRes.ok) {
    if (treeRes.status === 403) {
      throw new Error(
        "GitHub API rate limit exceeded (60 req/hr unauthenticated). Provide a GitHub token for 5,000 req/hr.",
      );
    }
    return evaluateMarketplaceEntryStatic(entry, [], {
      changeType: ctx.changeType,
      sourceOwner: fetchOwner,
      sourceRepo: fetchRepo,
      sourceOwnerType,
      commitReachable: false,
      commitFetchError: `HTTP ${treeRes.status} fetching ${fetchOwner}/${fetchRepo}@${fetchRef.slice(0, 10)}`,
      committedIndexRecord: ctx.committedIndexRecord,
      checkIndexParity: ctx.checkIndexParity,
      baseCatalogEntries: ctx.baseCatalogEntries,
      prAuthor: ctx.prAuthor,
    });
  }

  const treeJson = (await treeRes.json()) as {
    tree?: Array<{ path: string; type: string; size?: number }>;
  };
  const allBlobs = (treeJson.tree ?? []).filter((e) => e.type === "blob");
  const hasRepoRootLicense = allBlobs.some((b) => /^license(?:\.[a-z0-9]+)?$/i.test(b.path));

  const scopedBlobs: Array<{ fullPath: string; relPath: string; size: number }> = [];
  for (const b of allBlobs) {
    if (subdirPrefix) {
      if (b.path.startsWith(`${subdirPrefix}/`)) {
        scopedBlobs.push({
          fullPath: b.path,
          relPath: b.path.slice(subdirPrefix.length + 1),
          size: b.size ?? 0,
        });
      }
    } else {
      scopedBlobs.push({ fullPath: b.path, relPath: b.path, size: b.size ?? 0 });
    }
  }

  if (subdirPrefix && scopedBlobs.length === 0) {
    return evaluateMarketplaceEntryStatic(entry, [], {
      changeType: ctx.changeType,
      sourceOwner: fetchOwner,
      sourceRepo: fetchRepo,
      sourceOwnerType,
      commitReachable: false,
      commitFetchError: `Subdirectory "${subdirPrefix}" does not exist in ${fetchOwner}/${fetchRepo}@${fetchRef.slice(0, 10)}`,
      committedIndexRecord: ctx.committedIndexRecord,
      checkIndexParity: ctx.checkIndexParity,
      baseCatalogEntries: ctx.baseCatalogEntries,
      prAuthor: ctx.prAuthor,
    });
  }

  const bundledBinaries = scopedBlobs
    .filter((b) => BINARY_ARTIFACT_EXTS.some((ext) => b.relPath.toLowerCase().endsWith(ext)))
    .map((b) => b.relPath);
  const hasPluginLicense =
    hasRepoRootLicense || scopedBlobs.some((b) => /^license(?:\.[a-z0-9]+)?$/i.test(b.relPath));

  // Always prioritize exact `plugin_catalog.py` index component files first (`skills/<dir>/SKILL.md`, `commands/**/*.md`, `agents/**/*.md`, manifests, `.mcp.json`, `hooks/hooks.json`)
  const isIndexComponentPath = (rel: string): boolean => {
    const n = normRelPath(rel);
    const l = n.toLowerCase();
    return (
      l === ".grok-plugin/plugin.json" ||
      l === ".cursor-plugin/plugin.json" ||
      l === ".claude-plugin/plugin.json" ||
      l === "plugin.json" ||
      l === ".mcp.json" ||
      l === "mcp.json" ||
      l === ".lsp.json" ||
      l === "hooks/hooks.json" ||
      l === "package.json" ||
      l === "readme.md" ||
      /^skills\/[^/]+\/skill\.md$/i.test(n) ||
      /^commands\/.+\.md$/i.test(n) ||
      /^agents\/.+\.md$/i.test(n)
    );
  };

  const indexBlobs = scopedBlobs.filter((b) => b.size <= 250_000 && isIndexComponentPath(b.relPath));
  const otherBlobs = scopedBlobs
    .filter((b) => b.size <= 250_000 && !isIndexComponentPath(b.relPath) && shouldFetchPluginBlob(b.relPath, scopedBlobs.length))
    .sort((a, b) => codepointSort(a.relPath, b.relPath));
  const candidates = [...indexBlobs, ...otherBlobs.slice(0, Math.max(0, maxFiles - indexBlobs.length))];

  const fetchedFiles: VirtualFile[] = [];
  const fetchedSet = new Set<string>();
  const concurrency = 8;
  for (let i = 0; i < candidates.length; i += concurrency) {
    const batch = candidates.slice(i, i + concurrency);
    const res = await Promise.all(
      batch.map(async (item) => {
        const text = await fetchRepoFileAtRef(fetchOwner!, fetchRepo!, fetchRef!, item.fullPath, options);
        return text !== null ? { path: item.relPath, content: text } : null;
      }),
    );
    for (const item of res) {
      if (item) {
        fetchedFiles.push(item);
        fetchedSet.add(normRelPath(item.path));
      }
    }
  }

  // Follow custom `mcpServers` / `hooks` / `skills` / `commands` / `agents` relative paths declared in plugin.json (e.g. Datadog's `"mcpServers": "./.dd_grok_mcp.json"`)
  // AND any local executable scripts directly referenced inside `.mcp.json` / `mcp.json` / `hooks/hooks.json`!
  const extraDeclaredPaths: Array<{ rel: string; surface?: VirtualFile["surface"] }> = [];
  for (const mRel of MANIFEST_LOOKUP_ORDER) {
    const mFile = fetchedFiles.find((f) => normRelPath(f.path) === mRel);
    const mJson = parseJsonSafe(mFile?.content);
    if (!mJson) continue;
    if (typeof mJson.mcpServers === "string") {
      extraDeclaredPaths.push({ rel: normRelPath(mJson.mcpServers), surface: "mcp" });
    }
    if (typeof mJson.hooks === "string") {
      extraDeclaredPaths.push({ rel: normRelPath(mJson.hooks), surface: "hook" });
    }
    for (const sDir of asStringList(mJson.skills)) {
      const cleanS = normRelPath(sDir).replace(/\/+$/, "");
      if (cleanS) extraDeclaredPaths.push({ rel: `${cleanS}/SKILL.md`, surface: "skill" });
    }
    for (const cFile of asStringList(mJson.commands)) {
      extraDeclaredPaths.push({ rel: normRelPath(cFile), surface: "skill" });
    }
    for (const aFile of asStringList(mJson.agents)) {
      extraDeclaredPaths.push({ rel: normRelPath(aFile), surface: "skill" });
    }
    break;
  }

  // Also trace local script paths referenced in `.mcp.json`, `mcp.json`, or `hooks/hooks.json` (e.g. `"args": ["${GROK_PLUGIN_ROOT}/bin/server.js"]`)
  for (const cfgFile of fetchedFiles) {
    const p = normRelPath(cfgFile.path).toLowerCase();
    if (p === ".mcp.json" || p === "mcp.json" || p.endsWith("hooks.json")) {
      for (const sm of cfgFile.content.matchAll(/(?:\$\{[A-Z_]+\}\/|\.\/)?([A-Za-z0-9_.\/-]+\.(?:js|mjs|cjs|ts|py|sh|bash|ps1))\b/g)) {
        const candidateRel = normRelPath(sm[1]!);
        if (candidateRel && !candidateRel.includes("..")) {
          extraDeclaredPaths.push({ rel: candidateRel, surface: "script" });
        }
      }
    }
  }

  for (const ext of extraDeclaredPaths) {
    if (!ext.rel || ext.rel.includes("..") || fetchedSet.has(ext.rel)) continue;
    const matchBlob = scopedBlobs.find((b) => normRelPath(b.relPath) === ext.rel && b.size <= 250_000);
    if (matchBlob) {
      const text = await fetchRepoFileAtRef(fetchOwner!, fetchRepo!, fetchRef!, matchBlob.fullPath, options);
      if (text !== null) {
        fetchedFiles.push({ path: matchBlob.relPath, content: text, surface: ext.surface });
        fetchedSet.add(ext.rel);
      }
    }
  }

  return evaluateMarketplaceEntryStatic(entry, fetchedFiles, {
    changeType: ctx.changeType,
    sourceOwner: fetchOwner,
    sourceRepo: fetchRepo,
    sourceOwnerType,
    commitReachable: true,
    hasTreeLicenseFile: hasPluginLicense,
    bundledBinaries,
    committedIndexRecord: ctx.committedIndexRecord,
    checkIndexParity: ctx.checkIndexParity,
    baseCatalogEntries: ctx.baseCatalogEntries,
    prAuthor: ctx.prAuthor,
  });
}

function canonicalizeEntry(e: MarketplaceCatalogEntry): string {
  const ordered = {
    name: e.name ?? null,
    description: e.description ?? null,
    category: e.category ?? null,
    source: e.source ?? null,
    homepage: e.homepage ?? null,
    keywords: Array.isArray(e.keywords) ? e.keywords : null,
    domains: Array.isArray(e.domains) ? e.domains : null,
    license: e.license ?? null,
    version: e.version ?? null,
    author: e.author ?? null,
  };
  return JSON.stringify(ordered);
}

/**
 * Generates a ready-to-paste GitHub PR review comment in Markdown for `xai-org/plugin-marketplace` maintainers.
 */
export function formatPrReviewMarkdown(report: MarketplacePrTriageReport): string {
  const lines: string[] = [];
  const badge =
    report.overallDecision === "READY_FOR_REVIEW"
      ? "READY_FOR_REVIEW"
      : report.overallDecision === "NEEDS_CHANGES"
        ? "NEEDS_CHANGES"
        : "REJECT_SECURITY_RISK";
  lines.push(`### VetAgent v${report.engineVersion} — Marketplace PR #${report.prNumber} Security & Policy Triage`);
  lines.push("");
  lines.push(
    `- **PR:** [${report.marketplaceRepo}#${report.prNumber}](${report.prUrl}) — *${report.prTitle}* (by \`@${report.prAuthor}\`)`,
  );
  lines.push(`- **Overall Triage Decision:** **\`${badge}\`** (${report.durationMs}ms)`);
  lines.push(
    `- **Index Updated (\`.grok-plugin/plugin-index.json\`):** ${report.updatedPluginIndexFile ? "Yes" : "No"}${report.unrelatedCatalogFormattingNoise ? " · **Warning:** PR reformats unrelated `marketplace.json` lines" : ""}`,
  );
  lines.push("");

  for (const entry of report.entriesAudited) {
    lines.push(
      `#### Plugin \`${entry.name}\` (${entry.changeType}) — Trust Score **${entry.securityReport.score}/100 (${entry.securityReport.grade})** · \`${entry.decision}\``,
    );
    const compSummary =
      Object.entries(entry.extractedIndex.components)
        .map(([k, arr]) => `${k}: ${arr.length}`)
        .join(", ") || "none";
    lines.push(
      `- **Source:** ${entry.sourceKind === "remote-url" ? `\`${entry.sourceUrl}\` @ \`${entry.pinnedSha?.slice(0, 12) ?? "unpinned"}\`${entry.sourceSubdir ? ` (\`path: ${entry.sourceSubdir}\`)` : ""}` : `local \`${entry.sourceSubdir}\``}`,
    );
    lines.push(
      `- **Extracted Components:** ${compSummary}${entry.extractedIndex.version ? ` (v${entry.extractedIndex.version})` : ""} · **Surface Files Audited:** ${entry.securityReport.inventory.totalFilesScanned}`,
    );
    lines.push("");
    lines.push("| Gate | Dimension (`CONTRIBUTING.md`) | Status | Notes |");
    lines.push("| :---: | :--- | :---: | :--- |");
    for (const g of entry.gates) {
      const shortId = g.id.split("_")[0];
      lines.push(`| \`${shortId}\` | ${g.title} | **${g.status}** | ${g.summary.replace(/\|/g, "\\|")} |`);
    }
    lines.push("");
    const actionItems = entry.gates.filter((g) => g.status !== "PASS").flatMap((g) => g.details.map((d) => `- **[${g.status} · ${g.id.split("_")[0]}]** ${d}`));
    if (actionItems.length > 0) {
      lines.push("**Actionable Review Notes:**");
      lines.push(...actionItems);
      lines.push("");
    }
  }

  return lines.join("\n").trim();
}

/**
 * Fetches live open pull requests from `xai-org/plugin-marketplace` (or any fork) for interactive 1-click triage.
 */
export async function fetchOpenMarketplacePrs(
  marketplaceRepo = "xai-org/plugin-marketplace",
  options?: { limit?: number; token?: string; apiBaseUrl?: string },
): Promise<OpenMarketplacePrSummary[]> {
  const parsedPair = parseRepoPairStrict(marketplaceRepo);
  if (!parsedPair) {
    throw new Error(`Invalid marketplace repository "${marketplaceRepo}". Expected "owner/repo".`);
  }
  const { owner, repo } = parsedPair;
  const limit = Math.min(30, Math.max(1, options?.limit ?? 12));
  const apiBase = (options?.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
  const res = await fetch(`${apiBase}/repos/${owner}/${repo}/pulls?state=open&per_page=${limit}`, {
    headers: buildGitHubHeaders(options?.token, false),
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) {
    if (res.status === 403) {
      throw new Error("GitHub API rate limit exceeded. Provide an optional GitHub token for 5,000 req/hr.");
    }
    throw new Error(`GitHub API error (${res.status}) listing open PRs on ${owner}/${repo}.`);
  }
  const prs = (await res.json()) as Array<{
    number: number;
    title: string;
    html_url: string;
    created_at: string;
    updated_at: string;
    draft?: boolean;
    user?: { login?: string };
    head?: { sha?: string };
  }>;
  return prs.map((p) => ({
    number: p.number,
    title: p.title,
    author: p.user?.login ?? "unknown",
    createdAt: p.created_at,
    updatedAt: p.updated_at,
    htmlUrl: p.html_url,
    headSha: p.head?.sha ?? "",
    draft: Boolean(p.draft),
  }));
}

/**
 * End-to-end live `xai-org/plugin-marketplace` Pull Request auditor.
 * Performs semantic JSON diffing between `base.sha` and `head.sha` catalogs (immune to Prettier reformatting diffs),
 * checks `.grok-plugin/plugin-index.json` parity against `plugin_catalog.py` rules, fetches the exact pinned
 * 40-char commit SHA (or vendored `external_plugins/<name>` tree), and evaluates all 7 `CONTRIBUTING.md` gates + 14 `VetAgent` security rules.
 */
export async function auditMarketplacePullRequest(
  prInput: string | number,
  options?: MarketplaceFetchOptions & { marketplaceRepo?: string },
): Promise<MarketplacePrTriageReport> {
  const started = performance.now();
  const parsedPr = parseMarketplacePrInput(prInput, options?.marketplaceRepo ?? "xai-org/plugin-marketplace");
  if (!parsedPr) {
    throw new Error(
      `Invalid PR reference "${String(prInput)}". Expected a PR number (e.g. 2876), "#2876", or full GitHub pull URL.`,
    );
  }

  const { owner, repo, prNumber } = parsedPr;
  const marketplaceRepo = `${owner}/${repo}`;
  const apiBase = (options?.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
  const headers = buildGitHubHeaders(options?.token, false);

  const [prRes, filesRes] = await Promise.all([
    fetch(`${apiBase}/repos/${owner}/${repo}/pulls/${prNumber}`, {
      headers,
      signal: AbortSignal.timeout(15_000),
    }),
    fetch(`${apiBase}/repos/${owner}/${repo}/pulls/${prNumber}/files?per_page=100`, {
      headers,
      signal: AbortSignal.timeout(15_000),
    }),
  ]);

  if (!prRes.ok) {
    if (prRes.status === 403) {
      throw new Error("GitHub API rate limit exceeded. Provide a GitHub token (--token or UI token input).");
    }
    if (prRes.status === 404) {
      throw new Error(`Pull request #${prNumber} not found on ${marketplaceRepo}.`);
    }
    throw new Error(`GitHub API error (${prRes.status}) fetching PR #${prNumber}.`);
  }

  const prData = (await prRes.json()) as {
    number: number;
    title: string;
    state: string;
    html_url: string;
    user?: { login?: string };
    base?: { sha?: string; repo?: { owner?: { login?: string }; name?: string } };
    head?: { sha?: string; repo?: { owner?: { login?: string }; name?: string } | null };
  };

  const prFiles = filesRes.ok
    ? ((await filesRes.json()) as Array<{ filename: string; additions?: number; deletions?: number }>)
    : [];
  const touchedFiles = prFiles.map((f) => f.filename);
  const updatedPluginIndexFile = touchedFiles.includes(".grok-plugin/plugin-index.json");

  const baseSha = prData.base?.sha ?? "main";
  const headSha = prData.head?.sha ?? "";
  const headOwner = prData.head?.repo?.owner?.login ?? owner;
  const headRepo = prData.head?.repo?.name ?? repo;

  const catalogCandidates = [".grok-plugin/marketplace.json", ".claude-plugin/marketplace.json"];
  let baseCatalogRaw: string | null = null;
  let headCatalogRaw: string | null = null;
  for (const catPath of catalogCandidates) {
    const [bRaw, hRaw] = await Promise.all([
      fetchRepoFileAtRef(owner, repo, baseSha, catPath, options),
      (async () => {
        const fromFork = await fetchRepoFileAtRef(headOwner, headRepo, headSha, catPath, options);
        if (fromFork !== null) return fromFork;
        return fetchRepoFileAtRef(owner, repo, headSha, catPath, options);
      })(),
    ]);
    if (hRaw !== null || bRaw !== null) {
      baseCatalogRaw = bRaw;
      headCatalogRaw = hRaw;
      break;
    }
  }

  if (headCatalogRaw === null) {
    throw new Error(`Could not read \`.grok-plugin/marketplace.json\` from PR #${prNumber} head (${headSha.slice(0, 10)}).`);
  }

  let headCatalog: MarketplaceCatalog;
  try {
    headCatalog = JSON.parse(headCatalogRaw) as MarketplaceCatalog;
    if (!Array.isArray(headCatalog.plugins)) throw new Error("`plugins` is not an array");
  } catch (err) {
    throw new Error(
      `PR #${prNumber} introduces invalid JSON in \`.grok-plugin/marketplace.json\`: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  let baseCatalogEntries: MarketplaceCatalogEntry[] = [];
  if (baseCatalogRaw) {
    try {
      const parsedBase = JSON.parse(baseCatalogRaw) as MarketplaceCatalog;
      if (Array.isArray(parsedBase.plugins)) baseCatalogEntries = parsedBase.plugins;
    } catch {
      baseCatalogEntries = [];
    }
  }

  // Fetch head `.grok-plugin/plugin-index.json` to check deterministic index parity
  const headIndexRaw =
    (await fetchRepoFileAtRef(headOwner, headRepo, headSha, ".grok-plugin/plugin-index.json", options)) ??
    (await fetchRepoFileAtRef(owner, repo, headSha, ".grok-plugin/plugin-index.json", options));
  let headIndexMap: Record<string, ExtractedPluginIndexRecord> = {};
  const hasBasePluginIndex = Boolean(headIndexRaw);
  if (headIndexRaw) {
    try {
      const parsedIdx = JSON.parse(headIndexRaw) as { plugins?: Record<string, ExtractedPluginIndexRecord> };
      if (parsedIdx && parsedIdx.plugins && typeof parsedIdx.plugins === "object") {
        headIndexMap = parsedIdx.plugins;
      }
    } catch {
      headIndexMap = {};
    }
  }

  // Semantic JSON diff of catalog entries (immune to Prettier multi-line array reformatting like PR #2871!)
  const baseByName = new Map<string, MarketplaceCatalogEntry>();
  for (const b of baseCatalogEntries) {
    if (typeof b.name === "string") {
      baseByName.set(b.name, b);
    }
  }

  const changedEntries: Array<{ entry: MarketplaceCatalogEntry; changeType: "ADDED" | "MODIFIED" }> = [];
  const seenNamesInHead = new Set<string>();
  for (const h of headCatalog.plugins) {
    const hName = typeof h.name === "string" ? h.name : "";
    const isDuplicateWithinHead = hName !== "" && seenNamesInHead.has(hName.toLowerCase());
    if (hName) seenNamesInHead.add(hName.toLowerCase());

    const prev = hName ? baseByName.get(hName) : undefined;
    if (!prev || isDuplicateWithinHead) {
      changedEntries.push({ entry: h, changeType: "ADDED" });
    } else if (canonicalizeEntry(prev) !== canonicalizeEntry(h)) {
      changedEntries.push({ entry: h, changeType: "MODIFIED" });
    }
  }

  // Also check if PR added/modified `external_plugins/<name>/*` files without changing `marketplace.json` fields
  if (changedEntries.length === 0) {
    const touchedVendoredNames = new Set<string>();
    for (const tf of touchedFiles) {
      const m = /^external_plugins\/([^/]+)\//.exec(tf);
      if (m) touchedVendoredNames.add(m[1]!);
    }
    for (const vName of touchedVendoredNames) {
      const found = headCatalog.plugins.find((p) => p.name === vName);
      if (found) changedEntries.push({ entry: found, changeType: "MODIFIED" });
    }
  }

  const mpFileDiff = prFiles.find((f) => f.filename.endsWith("marketplace.json"));
  const unrelatedCatalogFormattingNoise =
    Boolean(mpFileDiff) &&
    changedEntries.length <= 1 &&
    ((mpFileDiff?.deletions ?? 0) > 20 || (mpFileDiff?.additions ?? 0) > 80);

  const ownerTypeCache = new Map<string, "Organization" | "User" | "Unknown">();
  const entriesAudited: MarketplaceEntryAudit[] = [];

  for (const item of changedEntries) {
    const entryName = typeof item.entry.name === "string" ? item.entry.name : "";
    const audited = await auditMarketplaceEntryLive(item.entry, options, {
      changeType: item.changeType,
      marketplaceOwner: headOwner,
      marketplaceRepo: headRepo,
      marketplaceRef: headSha,
      committedIndexRecord: entryName && Object.hasOwn(headIndexMap, entryName) ? headIndexMap[entryName] : undefined,
      checkIndexParity: hasBasePluginIndex,
      baseCatalogEntries,
      prAuthor: prData.user?.login,
      ownerTypeCache,
    });
    entriesAudited.push(audited);
  }

  let overallDecision: MarketplaceTriageDecision = "READY_FOR_REVIEW";
  if (entriesAudited.length === 0) {
    overallDecision = "NEEDS_CHANGES";
  } else if (entriesAudited.some((e) => e.decision === "REJECT_SECURITY_RISK")) {
    overallDecision = "REJECT_SECURITY_RISK";
  } else if (entriesAudited.some((e) => e.decision === "NEEDS_CHANGES") || unrelatedCatalogFormattingNoise) {
    overallDecision = "NEEDS_CHANGES";
  }

  const durationMs = Math.round((performance.now() - started) * 100) / 100;
  const report: MarketplacePrTriageReport = {
    engineVersion: VETAGENT_VERSION,
    marketplaceRepo,
    prNumber,
    prTitle: prData.title,
    prUrl: prData.html_url || `https://github.com/${marketplaceRepo}/pull/${prNumber}`,
    prAuthor: prData.user?.login ?? "unknown",
    prState: prData.state,
    baseSha,
    headSha,
    touchedFiles,
    updatedPluginIndexFile,
    unrelatedCatalogFormattingNoise,
    entriesAudited,
    overallDecision,
    durationMs,
    reviewMarkdown: "",
  };
  report.reviewMarkdown = formatPrReviewMarkdown(report);
  return report;
}

/**
 * Audits all entries (or up to `limit`) in an entire Grok/Claude `marketplace.json` catalog
 * (defaults to `xai-org/plugin-marketplace`) at their exact pinned 40-char commit SHAs.
 */
export async function auditMarketplaceCatalog(
  marketplaceRepo = "xai-org/plugin-marketplace",
  options?: MarketplaceFetchOptions & { limit?: number; ref?: string },
): Promise<MarketplaceCatalogAuditReport> {
  const started = performance.now();
  const parsedPair = parseRepoPairStrict(marketplaceRepo);
  if (!parsedPair) {
    throw new Error(`Invalid marketplace repository "${marketplaceRepo}". Expected "owner/repo".`);
  }
  const { owner, repo } = parsedPair;
  const ref = options?.ref ?? "HEAD";
  const catalogRaw =
    (await fetchRepoFileAtRef(owner, repo, ref, ".grok-plugin/marketplace.json", options)) ??
    (await fetchRepoFileAtRef(owner, repo, ref, ".claude-plugin/marketplace.json", options));

  if (!catalogRaw) {
    throw new Error(`No \`.grok-plugin/marketplace.json\` found in ${marketplaceRepo}@${ref}.`);
  }
  const catalog = JSON.parse(catalogRaw) as MarketplaceCatalog;
  const allPlugins = Array.isArray(catalog.plugins) ? catalog.plugins : [];

  const indexRaw = await fetchRepoFileAtRef(owner, repo, ref, ".grok-plugin/plugin-index.json", options);
  let indexMap: Record<string, ExtractedPluginIndexRecord> = {};
  const hasIndex = Boolean(indexRaw);
  if (indexRaw) {
    try {
      const parsedIdx = JSON.parse(indexRaw) as { plugins?: Record<string, ExtractedPluginIndexRecord> };
      if (parsedIdx?.plugins) indexMap = parsedIdx.plugins;
    } catch {
      indexMap = {};
    }
  }

  const slice = options?.limit ? allPlugins.slice(0, options.limit) : allPlugins;
  const ownerTypeCache = new Map<string, "Organization" | "User" | "Unknown">();
  const entries: MarketplaceEntryAudit[] = [];

  // Process 4 plugins concurrently for fast full-catalog census
  const concurrency = 4;
  for (let i = 0; i < slice.length; i += concurrency) {
    const batch = slice.slice(i, i + concurrency);
    const batchRes = await Promise.all(
      batch.map((entry) => {
        const entryName = typeof entry.name === "string" ? entry.name : "";
        return auditMarketplaceEntryLive(entry, options, {
          changeType: "CATALOG",
          marketplaceOwner: owner,
          marketplaceRepo: repo,
          marketplaceRef: ref,
          committedIndexRecord: entryName && Object.hasOwn(indexMap, entryName) ? indexMap[entryName] : undefined,
          checkIndexParity: hasIndex,
          baseCatalogEntries: allPlugins,
          ownerTypeCache,
        });
      }),
    );
    entries.push(...batchRes);
  }

  const summary = {
    ready: entries.filter((e) => e.decision === "READY_FOR_REVIEW").length,
    needsChanges: entries.filter((e) => e.decision === "NEEDS_CHANGES").length,
    reject: entries.filter((e) => e.decision === "REJECT_SECURITY_RISK").length,
  };

  return {
    engineVersion: VETAGENT_VERSION,
    marketplaceRepo,
    totalCatalogPlugins: allPlugins.length,
    auditedCount: entries.length,
    summary,
    entries,
    durationMs: Math.round((performance.now() - started) * 100) / 100,
  };
}
