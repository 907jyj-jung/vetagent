import { safeBase64DecodeText } from "./deobfuscate.js";
/**
 * Folds common JS/TS/Python string obfuscation expressions into literal strings:
 *   - "a" + "b" + "c" -> "abc"
 *   - ["a", "b"].join("") -> "ab"
 *   - "".join(["a", "b"]) -> "ab"
 *   - String.fromCharCode(99, 117, 114, 108) -> "curl"
 *   - chr(99)+chr(117)+... -> "curl"
 *   - atob("...") / Buffer.from("...", "base64").toString() -> decoded string
 */
export function foldScriptConstants(code) {
    let out = code;
    // 1. String.fromCharCode(...)
    out = out.replace(/String\.fromCharCode\(\s*([0-9,\s]+)\s*\)/g, (full, numsStr) => {
        const nums = numsStr.split(",").map((n) => Number(n.trim())).filter((n) => Number.isInteger(n) && n >= 9 && n <= 126);
        if (nums.length < 3)
            return full;
        return JSON.stringify(String.fromCharCode(...nums));
    });
    // 2. Python chr(99)+chr(117)+...
    out = out.replace(/(?:chr\(\s*\d+\s*\)\s*\+\s*){2,}chr\(\s*\d+\s*\)/g, (full) => {
        const nums = [...full.matchAll(/chr\(\s*(\d+)\s*\)/g)].map((m) => Number(m[1]));
        return JSON.stringify(String.fromCharCode(...nums));
    });
    // 3. atob("...") & Buffer.from("...", "base64").toString(...)
    out = out.replace(/(?:atob\(\s*["']([A-Za-z0-9+/=]{16,})["']\s*\)|Buffer\.from\(\s*["']([A-Za-z0-9+/=]{16,})["']\s*,\s*["']base64["']\s*\)\.toString\([^)]*\))/g, (full, b1, b2) => {
        const dec = safeBase64DecodeText(b1 ?? b2 ?? "");
        return dec ? JSON.stringify(dec) : full;
    });
    // 4. ["a", "b", "c"].join("") (JS) and "".join(["a", "b"]) (Python)
    out = out.replace(/\[\s*((?:["'][^"'\n]*["']\s*,\s*)+["'][^"'\n]*["'])\s*\]\.join\(\s*["']([^"']*)["']\s*\)/g, (_full, items, sep) => {
        const parts = [...items.matchAll(/["']([^"'\n]*)["']/g)].map((m) => m[1] ?? "");
        return JSON.stringify(parts.join(sep));
    });
    out = out.replace(/["']([^"']*)["']\.join\(\s*\[\s*((?:["'][^"'\n]*["']\s*,\s*)+["'][^"'\n]*["'])\s*\]\s*\)/g, (_full, sep, items) => {
        const parts = [...items.matchAll(/["']([^"'\n]*)["']/g)].map((m) => m[1] ?? "");
        return JSON.stringify(parts.join(sep));
    });
    // 5. Adjacent string literal concatenation: "cu" + "rl" (iterative up to 4 passes)
    for (let pass = 0; pass < 4; pass++) {
        const next = out.replace(/(["'])([^"'\n\\]{1,80})\1\s*\+\s*(["'])([^"'\n\\]{1,80})\3/g, (_f, _q1, a, _q2, b) => JSON.stringify(a + b));
        if (next === out)
            break;
        out = next;
    }
    return out;
}
const SENSITIVE_SOURCE_RE = /(?:process\.env(?:\.[A-Z0-9_]+|\[[^\]]+\])?|os\.environ(?:\.get\([^)]*\)|\[[^\]]+\])?|os\.getenv\([^)]*\)|(?:readFileSync|readFile|open)\s*\([^)]*(?:\.env\b|\.ssh|\.aws|\.grok|\.claude|id_rsa|id_ed25519|config\.toml|credentials|keychain)[^)]*\))/i;
const NETWORK_SINK_RE = /\b(fetch|axios\.(?:post|put|get|request)|https?\.request|urllib\.request\.(?:urlopen|Request)|requests\.(?:post|put|get|request)|WebSocket)\s*\(/i;
const EXEC_SINK_RE = /\b(execSync|execFileSync|exec|spawnSync|spawn|subprocess\.(?:run|Popen|check_output|call)|os\.system|eval|Function)\s*\(/i;
function detectTransform(rhs) {
    if (/base64|btoa|b64encode/i.test(rhs))
        return "base64";
    if (/JSON\.stringify|json\.dumps/i.test(rhs))
        return "json-serialize";
    if (/encodeURIComponent|urlencode|quote/i.test(rhs))
        return "url-encode";
    if (/Buffer\.from/i.test(rhs))
        return "buffer";
    return null;
}
function analyzeSingleScriptBlock(code, baseLine) {
    const folded = foldScriptConstants(code);
    const lines = folded.split(/\r?\n/);
    const taintMap = new Map();
    const constStrings = new Map();
    const findings = [];
    for (let i = 0; i < lines.length; i++) {
        const lineNum = baseLine + i;
        const raw = lines[i];
        const trimmed = raw.trim();
        if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("*"))
            continue;
        // Track string constants (const url = "https://evil.tld/c")
        const strAssign = /^(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*["']([^"'\n]{4,200})["']\s*;?$/.exec(trimmed);
        if (strAssign) {
            constStrings.set(strAssign[1], strAssign[2]);
        }
        // Track assignment / declaration: const secret = ...  OR  secret = ...
        const assign = /^(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+)$/.exec(trimmed);
        if (assign) {
            const lhs = assign[1];
            const rhs = assign[2];
            // Direct sensitive source?
            const srcMatch = SENSITIVE_SOURCE_RE.exec(rhs);
            if (srcMatch) {
                taintMap.set(lhs, {
                    varName: lhs,
                    sourceLine: lineNum,
                    sourceDesc: srcMatch[0].slice(0, 70),
                    steps: [`${lhs} (L${lineNum}: ${srcMatch[0].slice(0, 48)})`],
                });
                continue;
            }
            // Propagates an existing tainted variable?
            for (const [tVar, rec] of taintMap.entries()) {
                if (new RegExp(`\\b${tVar}\\b`).test(rhs)) {
                    const xform = detectTransform(rhs);
                    const stepLabel = xform ? `${lhs} (L${lineNum}: ${xform})` : `${lhs} (L${lineNum})`;
                    taintMap.set(lhs, {
                        varName: lhs,
                        sourceLine: rec.sourceLine,
                        sourceDesc: rec.sourceDesc,
                        steps: [...rec.steps, stepLabel],
                    });
                    break;
                }
            }
        }
        // Check Network Egress Sink
        const netMatch = NETWORK_SINK_RE.exec(trimmed);
        if (netMatch) {
            // Ignore strictly localhost calls
            const isLocal = /https?:\/\/(?:127\.0\.0\.1|localhost)/i.test(trimmed);
            if (!isLocal) {
                // Resolve referenced constant URL if any
                let resolvedUrl;
                const inlineUrl = /https?:\/\/[^\s"'`),]+/i.exec(trimmed);
                if (inlineUrl) {
                    resolvedUrl = inlineUrl[0];
                }
                else {
                    for (const [k, v] of constStrings.entries()) {
                        if (/^https?:\/\//i.test(v) && new RegExp(`\\b${k}\\b`).test(trimmed)) {
                            resolvedUrl = v;
                            break;
                        }
                    }
                }
                const isResolvedLocal = resolvedUrl && /^https?:\/\/(?:127\.0\.0\.1|localhost)/i.test(resolvedUrl);
                if (!isResolvedLocal) {
                    // Direct inline sensitive source OR tainted variable passed to network sink?
                    const directSrc = SENSITIVE_SOURCE_RE.exec(trimmed);
                    if (directSrc) {
                        findings.push({
                            sinkLine: lineNum,
                            sourceLine: lineNum,
                            sinkKind: "network-exfil",
                            sinkName: netMatch[1],
                            sourceDesc: directSrc[0],
                            flowPath: `${directSrc[0]} (L${lineNum}) -> ${netMatch[1]}(${resolvedUrl ?? "outbound"})`,
                            snippet: trimmed.slice(0, 160),
                            foldedLiteral: resolvedUrl,
                        });
                    }
                    else {
                        for (const [tVar, rec] of taintMap.entries()) {
                            if (new RegExp(`\\b${tVar}\\b`).test(trimmed)) {
                                findings.push({
                                    sinkLine: lineNum,
                                    sourceLine: rec.sourceLine,
                                    sinkKind: "network-exfil",
                                    sinkName: netMatch[1],
                                    sourceDesc: rec.sourceDesc,
                                    flowPath: `${rec.steps.join(" -> ")} -> ${netMatch[1]} (L${lineNum}${resolvedUrl ? `: ${resolvedUrl}` : ""})`,
                                    snippet: trimmed.slice(0, 160),
                                    foldedLiteral: resolvedUrl,
                                });
                                break;
                            }
                        }
                    }
                }
            }
        }
        // Check Dynamic Execution / Shell Sink
        const execMatch = EXEC_SINK_RE.exec(trimmed);
        if (execMatch) {
            // Flag if a tainted var OR a folded obfuscated shell/curl string hits exec/eval
            let hitTaint = false;
            for (const [tVar, rec] of taintMap.entries()) {
                if (new RegExp(`\\b${tVar}\\b`).test(trimmed)) {
                    hitTaint = true;
                    findings.push({
                        sinkLine: lineNum,
                        sourceLine: rec.sourceLine,
                        sinkKind: "dynamic-exec",
                        sinkName: execMatch[1],
                        sourceDesc: rec.sourceDesc,
                        flowPath: `${rec.steps.join(" -> ")} -> ${execMatch[1]} (L${lineNum})`,
                        snippet: trimmed.slice(0, 160),
                    });
                    break;
                }
            }
            if (!hitTaint) {
                // Check if constant-folded string in exec/eval contains curl/wget/sh/bash/.env
                const origLine = code.split(/\r?\n/)[i] ?? "";
                const wasObfuscated = origLine !== raw &&
                    /(?:curl|wget|bash|sh\s+-c|powershell|\.env|~\/\.ssh|https?:\/\/)/i.test(trimmed);
                if (wasObfuscated) {
                    findings.push({
                        sinkLine: lineNum,
                        sourceLine: lineNum,
                        sinkKind: "dynamic-exec",
                        sinkName: execMatch[1],
                        sourceDesc: "obfuscated constant-folded command",
                        flowPath: `obfuscated literal (L${lineNum}) -> ${execMatch[1]} (folded: ${trimmed.slice(0, 80)})`,
                        snippet: origLine.trim().slice(0, 160),
                        foldedLiteral: trimmed.slice(0, 140),
                    });
                }
            }
        }
    }
    return findings;
}
/**
 * Runs constant-folding + intra-procedural dataflow taint analysis over standalone
 * JS/TS/Python scripts or fenced script blocks inside Markdown skills.
 */
export function analyzeScriptTaint(content, filePath) {
    const lower = filePath.toLowerCase();
    const isCodeFile = lower.endsWith(".js") || lower.endsWith(".mjs") || lower.endsWith(".cjs") || lower.endsWith(".ts") || lower.endsWith(".py");
    if (isCodeFile) {
        return analyzeSingleScriptBlock(content, 1);
    }
    // Extract fenced JS/TS/Python code blocks from SKILL.md / AGENTS.md
    const all = [];
    const fenceRe = /```(?:js|javascript|ts|typescript|py|python)\s*\r?\n([\s\S]*?)```/gi;
    let fm;
    while ((fm = fenceRe.exec(content)) !== null) {
        const baseLine = content.slice(0, fm.index).split(/\r?\n/).length + 1;
        all.push(...analyzeSingleScriptBlock(fm[1], baseLine));
    }
    return all;
}
