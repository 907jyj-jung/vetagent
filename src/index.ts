export { VETAGENT_VERSION } from "./version.js";
export {
  RULE_CATALOG,
  classifyAgentSurface,
  inferSurfaceByExtension,
  isAgentSurfacePath,
  isLocalhostUrl,
  isPlaceholderDomainUrl,
} from "./rules.js";
export {
  detectUnicodeSmuggling,
  encodeUnicodeTagPayload,
  encodeVariationSelectorPayload,
  extractEncodedBlobs,
  isMostlyPrintableText,
  safeBase64DecodeText,
} from "./deobfuscate.js";
export {
  analyzeShellContent,
  type InlineScriptPayload,
  type ResolvedShellCommand,
  type ShellAnalysisResult,
} from "./shell-ast.js";
export { analyzeScriptTaint, foldScriptConstants, type TaintFlowFinding } from "./script-taint.js";
export { extractUnicodeTagSmuggling, sanitizeAgentText, scanVirtualFiles } from "./scanner.js";
export { exportSarif } from "./sarif.js";
export { parseGitHubTarget, fetchGitHubAgentFiles, type GitHubFetchResult } from "./github-fetcher.js";
export { runLlmSemanticAudit } from "./llm-auditor.js";
export { getAttackFixtures, type AttackFixture } from "./fixtures.js";
export { getRedTeamCorpus, runRedTeamBenchmark, type RedTeamBenchmarkReport } from "./redteam-bench.js";
export { collectLocalAgentFiles } from "./fs-scanner.js";
export { runSessionStartHook, evaluatePreToolPayload, type HookOutcome } from "./hook-runner.js";
export { handleVetagentMcp, startVetagentMcp } from "./mcp-server.js";
export {
  auditMarketplaceCatalog,
  auditMarketplaceEntryLive,
  auditMarketplacePullRequest,
  evaluateMarketplaceEntryStatic,
  extractPluginComponentsFromVirtualFiles,
  fetchOpenMarketplacePrs,
  formatPrReviewMarkdown,
  parseMarketplacePrInput,
  type ComplianceGateId,
  type ComplianceGateResult,
  type ExtractedPluginComponent,
  type ExtractedPluginIndexRecord,
  type MarketplaceCatalog,
  type MarketplaceCatalogAuditReport,
  type MarketplaceCatalogEntry,
  type MarketplaceEntryAudit,
  type MarketplacePrTriageReport,
  type MarketplaceTriageDecision,
  type OpenMarketplacePrSummary,
} from "./marketplace-triage.js";
export type * from "./types.js";
