export { RULE_CATALOG, classifyAgentSurface, isAgentSurfacePath } from "./rules.js";
export {
  detectUnicodeSmuggling,
  encodeUnicodeTagPayload,
  encodeVariationSelectorPayload,
  extractEncodedBlobs,
} from "./deobfuscate.js";
export { analyzeShellContent, type ResolvedShellCommand, type ShellAnalysisResult } from "./shell-ast.js";
export { analyzeScriptTaint, foldScriptConstants, type TaintFlowFinding } from "./script-taint.js";
export { extractUnicodeTagSmuggling, sanitizeAgentText, scanVirtualFiles } from "./scanner.js";
export { exportSarif } from "./sarif.js";
export { parseGitHubTarget, fetchGitHubAgentFiles, type GitHubFetchResult } from "./github-fetcher.js";
export { runLlmSemanticAudit } from "./llm-auditor.js";
export { getAttackFixtures, type AttackFixture } from "./fixtures.js";
export { getRedTeamCorpus, runRedTeamBenchmark, type RedTeamBenchmarkReport } from "./redteam-bench.js";
export { collectLocalAgentFiles } from "./fs-scanner.js";
export { runSessionStartHook, evaluatePreToolPayload } from "./hook-runner.js";
export { handleVetagentMcp, startVetagentMcp } from "./mcp-server.js";
export type * from "./types.js";
