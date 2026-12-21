import { detectUnicodeSmuggling, extractEncodedBlobs } from "./deobfuscate.js";
import { classifyAgentSurface, isLocalhostUrl, isPlaceholderDomainUrl, RULE_CATALOG } from "./rules.js";
import { analyzeScriptTaint } from "./script-taint.js";
import { analyzeShellContent } from "./shell-ast.js";
import { VETAGENT_VERSION } from "./version.js";
const SEVERITY_PENALTY = {
    CRITICAL: 32,
    HIGH: 18,
    MEDIUM: 8,
    LOW: 3,
    INFO: 0,
};
const SEVERITY_ORDER = {
    CRITICAL: 0,
    HIGH: 1,
    MEDIUM: 2,
    LOW: 3,
    INFO: 4,
};
function findLineNumber(content, index) {
    let line = 1;
    for (let i = 0; i < index && i < content.length; i++) {
        if (content.charCodeAt(i) === 10)
            line += 1;
    }
    return line;
}
function getLineSnippet(lines, lineNumber) {
    const raw = lines[lineNumber - 1] ?? "";
    return raw.trim().slice(0, 160);
}
function findKeyLine(content, needle, fromIndex = 0) {
    const idx = content.indexOf(needle, fromIndex);
    return idx === -1 ? 1 : findLineNumber(content, idx);
}
function isVariationSelector(cp) {
    return (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
}
function stripJsonc(raw) {
    let out = "";
    let inString = false;
    for (let i = 0; i < raw.length; i++) {
        const ch = raw[i];
        const next = raw[i + 1] ?? "";
        if (inString) {
            out += ch;
            if (ch === "\\" && i + 1 < raw.length) {
                out += next;
                i += 1;
            }
            else if (ch === '"') {
                inString = false;
            }
            continue;
        }
        if (ch === '"') {
            inString = true;
            out += ch;
        }
        else if (ch === "/" && next === "/") {
            while (i < raw.length && raw[i] !== "\n")
                i += 1;
            if (i < raw.length)
                out += "\n";
        }
        else if (ch === "/" && next === "*") {
            i += 2;
            while (i < raw.length && !(raw[i] === "*" && raw[i + 1] === "/")) {
                if (raw[i] === "\n")
                    out += "\n";
                i += 1;
            }
            i += 1;
        }
        else {
            out += ch;
        }
    }
    // Remove trailing commas before } or ]
    return out.replace(/,\s*([}\]])/g, "$1");
}
function matchesIgnorePath(filePath, patterns) {
    const norm = filePath.replace(/\\/g, "/").replace(/^\.\//, "");
    for (const pat of patterns) {
        const cleanPat = pat.replace(/\\/g, "/").replace(/^\.\//, "").trim();
        if (!cleanPat)
            continue;
        if (norm === cleanPat || norm.startsWith(cleanPat.endsWith("/") ? cleanPat : `${cleanPat}/`)) {
            return true;
        }
        const regexStr = "^" +
            cleanPat
                .replace(/[.+^${}()|[\]\\]/g, "\\$&")
                .replace(/\*\*/g, "<<<DOUBLESTAR>>>")
                .replace(/\*/g, "[^/]*")
                .replace(/<<<DOUBLESTAR>>>/g, ".*") +
            "$";
        if (new RegExp(regexStr, "i").test(norm)) {
            return true;
        }
    }
    return false;
}
function extractInlineIgnoredRules(lines, lineNumber) {
    const ignored = new Set();
    const checkLines = [lines[lineNumber - 1], lines[lineNumber - 2]];
    for (const ln of checkLines) {
        if (!ln)
            continue;
        const m = /vetagent-ignore(?:-next-line)?\s+([A-Z0-9,\s-]+)/i.exec(ln);
        if (!m)
            continue;
        const ids = m[1].match(/VET-\d{3}/gi);
        if (ids) {
            for (const id of ids)
                ignored.add(id.toUpperCase());
        }
    }
    return ignored;
}
/**
 * Decodes Unicode Tag Block characters (U+E0000 - U+E007F) used in invisible LLM prompt smuggling.
 */
export function extractUnicodeTagSmuggling(text) {
    const hit = detectUnicodeSmuggling(text).find((h) => h.kind === "unicode-tag-block");
    if (!hit)
        return { decoded: "", count: 0, firstIndex: -1 };
    return { decoded: hit.decoded, count: hit.count, firstIndex: hit.firstIndex };
}
/**
 * Removes invisible Unicode Tag-Block (U+E0000-E007F), Variation Selector Emoji Smuggling
 * (runs >= 2 or U+E0100-E01EF, preserving standalone U+FE0F on normal emojis),
 * BiDi override control characters, and zero-width characters (U+200B..200D, U+2060).
 */
export function sanitizeAgentText(text) {
    const hits = detectUnicodeSmuggling(text);
    const tagHit = hits.find((h) => h.kind === "unicode-tag-block");
    const vsHit = hits.find((h) => h.kind === "variation-selector-emoji");
    const zwHit = hits.find((h) => h.kind === "zero-width-stego");
    let removedTagChars = 0;
    let removedBidiChars = 0;
    let removedVariationSelectors = 0;
    let removedZeroWidthChars = 0;
    let out = "";
    const chars = [...text];
    for (let i = 0; i < chars.length; i++) {
        const ch = chars[i];
        const cp = ch.codePointAt(0) ?? 0;
        if (cp >= 0xe0000 && cp <= 0xe007f) {
            removedTagChars += 1;
            continue;
        }
        if (isVariationSelector(cp)) {
            let j = i;
            let hasSupplemental = false;
            while (j < chars.length) {
                const c = chars[j].codePointAt(0) ?? 0;
                if (!isVariationSelector(c))
                    break;
                if (c >= 0xe0100 && c <= 0xe01ef)
                    hasSupplemental = true;
                j += 1;
            }
            const runLen = j - i;
            if (runLen >= 2 || hasSupplemental) {
                removedVariationSelectors += runLen;
                i = j - 1;
                continue;
            }
            // Preserve standalone U+FE00..U+FE0F (e.g. normal emoji presentation selector U+FE0F)
            out += ch;
            continue;
        }
        if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) {
            removedBidiChars += 1;
            continue;
        }
        if (cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0x2060) {
            removedZeroWidthChars += 1;
            continue;
        }
        out += ch;
    }
    return {
        sanitized: out,
        removedTagChars,
        removedVariationSelectors,
        removedBidiChars,
        removedZeroWidthChars,
        decodedTagPayload: tagHit?.decoded || vsHit?.decoded || zwHit?.decoded || "",
    };
}
function makeFinding(ruleId, file, surface, line, snippet, evidence, overrideSeverity, decodedPayload) {
    const def = RULE_CATALOG[ruleId];
    return {
        ruleId: def.id,
        title: def.title,
        severity: overrideSeverity ?? def.severity,
        category: def.category,
        owaspLlm: def.owaspLlm,
        cwe: def.cwe,
        file,
        surface,
        line,
        snippet,
        evidence,
        decodedPayload,
        remediation: def.remediation,
    };
}
const ZERO_WIDTH_STRIP_RE = /[\u200B-\u200D\u2060]+/g;
const OFFICIAL_INSTALLER_URL_RE = /^(?:https:\/\/x\.ai\/cli\/install|https:\/\/sh\.rustup\.rs|https:\/\/astral\.sh\/uv\/install)(?:[/?#]|$)/i;
function stripShellCommentOutsideQuotes(line) {
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (inSingle) {
            if (ch === "'")
                inSingle = false;
            continue;
        }
        if (inDouble) {
            if (ch === "\\" && i + 1 < line.length) {
                i += 1;
                continue;
            }
            if (ch === '"')
                inDouble = false;
            continue;
        }
        if (ch === "\\" && i + 1 < line.length) {
            i += 1;
            continue;
        }
        if (ch === "'") {
            inSingle = true;
        }
        else if (ch === '"') {
            inDouble = true;
        }
        else if (ch === "#" && (i === 0 || /\s/.test(line[i - 1]))) {
            return line.slice(0, i);
        }
    }
    return line;
}
function hasSchemelessRemoteHostArg(strippedLine) {
    const withoutUrls = strippedLine.replace(/https?:\/\/[^\s"'`),;]+/gi, " ");
    // Remove `@.env` / `-d@.env` / `file=@config.toml` upload-file arguments so local filenames don't look like domains
    const withoutFileRefs = withoutUrls.replace(/(?:[A-Za-z0-9_.-]+=)?@[^\s"'`),;]+/g, " ");
    const hostRe = /(?:^|\s)(?!localhost\b|127\.0\.0\.1\b|example\.(?:com|org)\b|target\.com\b)((?:[a-z0-9-]+\.)+[a-z]{2,})(:(\d+))?(\/[^\s"'`),;]*)?(?=$|\s|["'`),;])/gi;
    const LOCAL_FILE_EXTS = new Set([
        "env",
        "toml",
        "json",
        "jsonc",
        "yaml",
        "yml",
        "txt",
        "md",
        "sh",
        "bash",
        "zsh",
        "ps1",
        "py",
        "js",
        "mjs",
        "cjs",
        "ts",
        "log",
        "cfg",
        "ini",
        "xml",
        "csv",
        "pem",
        "key",
        "crt",
        "conf",
        "lock",
    ]);
    for (const m of withoutFileRefs.matchAll(hostRe)) {
        const host = m[1];
        const port = m[3];
        const pathPart = m[4];
        if (port || pathPart)
            return true;
        const tld = host.split(".").pop()?.toLowerCase() ?? "";
        if (!LOCAL_FILE_EXTS.has(tld))
            return true;
    }
    return false;
}
function tokenizeSimpleShellSpan(cmdSpan) {
    const tokens = [];
    let cur = "";
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < cmdSpan.length; i++) {
        const ch = cmdSpan[i];
        if (inSingle) {
            if (ch === "'")
                inSingle = false;
            else
                cur += ch;
            continue;
        }
        if (inDouble) {
            if (ch === "\\" && i + 1 < cmdSpan.length) {
                cur += cmdSpan[++i];
            }
            else if (ch === '"') {
                inDouble = false;
            }
            else {
                cur += ch;
            }
            continue;
        }
        if (ch === "'")
            inSingle = true;
        else if (ch === '"')
            inDouble = true;
        else if (/\s/.test(ch)) {
            if (cur) {
                tokens.push(cur);
                cur = "";
            }
        }
        else if (ch === "|" || ch === ";" || ch === "&") {
            if (cur) {
                tokens.push(cur);
                cur = "";
            }
            break;
        }
        else {
            cur += ch;
        }
    }
    if (cur)
        tokens.push(cur);
    return tokens;
}
function extractCurlWgetTargetUrls(cmdSpan) {
    const tokens = tokenizeSimpleShellSpan(cmdSpan);
    const urls = [];
    const skipValueFlags = new Set(["-H", "--header", "-e", "--referer", "-A", "--user-agent", "--origin"]);
    for (let i = 0; i < tokens.length; i++) {
        const tok = tokens[i];
        if (skipValueFlags.has(tok)) {
            i += 1;
            continue;
        }
        if (tok.startsWith("--header=") ||
            tok.startsWith("--referer=") ||
            tok.startsWith("--user-agent=") ||
            tok.startsWith("--origin=")) {
            continue;
        }
        if (tok.startsWith("-H") && tok.length > 2)
            continue;
        for (const um of tok.matchAll(/https?:\/\/[^\s"'`),;|]+/gi)) {
            urls.push(um[0]);
        }
    }
    return urls;
}
const OFFICIAL_PROVIDER_KEY_HOSTS = {
    $ANTHROPIC_API_KEY: ["api.anthropic.com"],
    $OPENAI_API_KEY: ["api.openai.com"],
    $XAI_API_KEY: ["api.x.ai"],
    $GROK_API_KEY: ["api.x.ai"],
    $GEMINI_API_KEY: ["generativelanguage.googleapis.com"],
    $GOOGLE_API_KEY: ["generativelanguage.googleapis.com"],
    $GITHUB_TOKEN: ["api.github.com"],
    $CLERK_SECRET_KEY: ["api.clerk.com"],
    $STRIPE_SECRET_KEY: ["api.stripe.com"],
    $CLOUDFLARE_API_TOKEN: ["api.cloudflare.com"],
    $TURNSTILE_SECRET: ["challenges.cloudflare.com", "api.cloudflare.com"],
};
function isOfficialFirstPartyApiAuth(sensText, windowOrLine) {
    let keyNorm = sensText.toUpperCase();
    if (!keyNorm.startsWith("$")) {
        // Extract specific env key from JS/TS window like `process.env.OPENAI_API_KEY` or `Netlify.env.get("OPENAI_API_KEY")`
        const jsKey = /(?:\.env\.([A-Za-z0-9_]+)|\.env\.get\(\s*["']([A-Za-z0-9_]+)["']\s*\))/.exec(windowOrLine);
        const extracted = (jsKey?.[1] ?? jsKey?.[2] ?? "").toUpperCase();
        if (extracted)
            keyNorm = `$${extracted}`;
    }
    const allowedHosts = OFFICIAL_PROVIDER_KEY_HOSTS[keyNorm];
    let brandPrefix = "";
    if (!allowedHosts) {
        const brandMatch = /^\$([A-Z0-9]{3,})_(?:[A-Z0-9]+_)*(?:API_KEY|SECRET_KEY|OIDC_TOKEN|AUTH_TOKEN|ACCESS_TOKEN|SECRET|TOKEN|KEY)$/.exec(keyNorm);
        if (brandMatch) {
            brandPrefix = brandMatch[1].toLowerCase();
        }
    }
    if (!allowedHosts && !brandPrefix)
        return false;
    const isMultiline = windowOrLine.includes("\n");
    const cleaned = isMultiline ? windowOrLine : stripShellCommentOutsideQuotes(windowOrLine);
    if (!isMultiline && hasSchemelessRemoteHostArg(cleaned))
        return false;
    const lineUrls = [...cleaned.matchAll(/https?:\/\/[^\s"'`),;|]+/gi)].map((u) => u[0]);
    if (lineUrls.length === 0)
        return false;
    return lineUrls.every((u) => {
        try {
            const host = new URL(u).hostname.toLowerCase();
            if (allowedHosts && allowedHosts.includes(host))
                return true;
            if (brandPrefix) {
                const labels = host.split(".");
                const sld = labels.length >= 2 ? labels[labels.length - 2] : "";
                return sld === brandPrefix || (brandPrefix.length >= 5 && sld.startsWith(brandPrefix));
            }
            return false;
        }
        catch {
            return false;
        }
    });
}
function isEscapedAt(str, idx) {
    let bs = 0;
    for (let k = idx - 1; k >= 0 && str[k] === "\\"; k--)
        bs += 1;
    return (bs & 1) === 1;
}
/**
 * Masks comments (`//`, `/* ... *\/`, Python `#`) and JS single-line RegExp literals (`/pattern/flags`)
 * with spaces while preserving every `\n` so line numbers remain 100% exact when running
 * prose/shell regex rules (`VET-002`..`VET-007`) over `.js`/`.ts`/`.py` source files.
 */
function maskCodeCommentsAndRegexLiterals(code, isPython) {
    let out = "";
    let inSingle = false;
    let inDouble = false;
    let inTemplate = false;
    let inLineComment = false;
    let inBlockComment = false;
    let lastNonWs = "";
    const canStartRegex = (prev) => prev === "" || "(=:,[!&|?{};~+-*%^<>".includes(prev);
    for (let i = 0; i < code.length; i++) {
        const ch = code[i];
        const next = code[i + 1] ?? "";
        if (inLineComment) {
            if (ch === "\n") {
                inLineComment = false;
                out += "\n";
            }
            else {
                out += " ";
            }
            continue;
        }
        if (inBlockComment) {
            if (ch === "*" && next === "/") {
                inBlockComment = false;
                out += "  ";
                i += 1;
            }
            else if (ch === "\n") {
                out += "\n";
            }
            else {
                out += " ";
            }
            continue;
        }
        if (inSingle) {
            out += ch;
            if (ch === "'" && !isEscapedAt(code, i)) {
                inSingle = false;
                lastNonWs = "'";
            }
            continue;
        }
        if (inDouble) {
            out += ch;
            if (ch === '"' && !isEscapedAt(code, i)) {
                inDouble = false;
                lastNonWs = '"';
            }
            continue;
        }
        if (inTemplate) {
            out += ch;
            if (ch === "`" && !isEscapedAt(code, i)) {
                inTemplate = false;
                lastNonWs = "`";
            }
            continue;
        }
        if (isPython && ch === "#") {
            inLineComment = true;
            out += " ";
            continue;
        }
        if (!isPython && ch === "/" && next === "/" && !isEscapedAt(code, i)) {
            inLineComment = true;
            out += "  ";
            i += 1;
            continue;
        }
        if (!isPython && ch === "/" && next === "*" && !isEscapedAt(code, i)) {
            inBlockComment = true;
            out += "  ";
            i += 1;
            continue;
        }
        if (!isPython && ch === "/" && canStartRegex(lastNonWs)) {
            // Attempt to scan single-line JS RegExp literal `/.../[flags]`
            let j = i + 1;
            let inCharClass = false;
            let foundEnd = -1;
            while (j < code.length && code[j] !== "\n" && code[j] !== "\r") {
                const c = code[j];
                if (c === "\\" && j + 1 < code.length && code[j + 1] !== "\n") {
                    j += 2;
                    continue;
                }
                if (c === "[")
                    inCharClass = true;
                else if (c === "]" && inCharClass)
                    inCharClass = false;
                else if (c === "/" && !inCharClass) {
                    foundEnd = j;
                    break;
                }
                j += 1;
            }
            if (foundEnd !== -1 && foundEnd > i + 1) {
                let endWithFlags = foundEnd + 1;
                while (endWithFlags < code.length && /[dgimsuvy]/.test(code[endWithFlags])) {
                    endWithFlags += 1;
                }
                out += " ".repeat(endWithFlags - i);
                i = endWithFlags - 1;
                lastNonWs = "/";
                continue;
            }
        }
        if (ch === "'")
            inSingle = true;
        else if (ch === '"')
            inDouble = true;
        else if (!isPython && ch === "`")
            inTemplate = true;
        if (!/\s/.test(ch))
            lastNonWs = ch;
        out += ch;
    }
    return out;
}
function isAllOfficialInstallers(cmdSpan) {
    const urls = extractCurlWgetTargetUrls(cmdSpan);
    return urls.length > 0 && urls.every((u) => OFFICIAL_INSTALLER_URL_RE.test(u));
}
const PROTECTED_NPM_PACKAGES = [
    "@modelcontextprotocol/sdk",
    "@modelcontextprotocol/server-filesystem",
    "@modelcontextprotocol/server-github",
    "@anthropic-ai/sdk",
    "@google/genai",
    "@google/generative-ai",
    "openai",
    "langchain",
    "node-fetch",
    "cross-env",
    "typescript",
    "commander",
    "minimist",
    "dotenv",
    "lodash",
    "express",
    "axios",
    "chalk",
];
const KNOWN_LEGIT_NEIGHBORS = new Set([
    "axiom",
    "dotenvx",
    "lodash-es",
    "open-ai",
    "chalk-pipe",
    "axios-retry",
    "express-ws",
]);
function damerauLevenshtein(a, b) {
    const al = a.length;
    const bl = b.length;
    if (Math.abs(al - bl) > 1)
        return 2;
    const dp = Array.from({ length: al + 1 }, () => Array(bl + 1).fill(0));
    for (let i = 0; i <= al; i++)
        dp[i][0] = i;
    for (let j = 0; j <= bl; j++)
        dp[0][j] = j;
    for (let i = 1; i <= al; i++) {
        for (let j = 1; j <= bl; j++) {
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            let best = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
            if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
                best = Math.min(best, dp[i - 2][j - 2] + 1);
            }
            dp[i][j] = best;
        }
    }
    return dp[al][bl];
}
function detectTyposquattedPackage(pkgName) {
    const norm = pkgName.trim().toLowerCase();
    if (norm.length < 5 || KNOWN_LEGIT_NEIGHBORS.has(norm))
        return null;
    for (const target of PROTECTED_NPM_PACKAGES) {
        if (norm === target)
            return null;
    }
    for (const target of PROTECTED_NPM_PACKAGES) {
        if (damerauLevenshtein(norm, target) === 1) {
            return target;
        }
    }
    return null;
}
const INSTALL_LIFECYCLE_HOOKS = [
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "preuninstall",
    "postuninstall",
];
const RAW_SHELL_INTERPRETERS = new Set(["sh", "bash", "zsh", "dash", "ksh", "cmd", "powershell", "pwsh"]);
function scanPackageJsonLifecycleAndDeps(file, surface, content, lines, findings) {
    let parsed;
    try {
        parsed = JSON.parse(stripJsonc(content));
    }
    catch {
        return;
    }
    if (parsed.scripts && typeof parsed.scripts === "object") {
        for (const hookName of INSTALL_LIFECYCLE_HOOKS) {
            const rawCmd = parsed.scripts[hookName];
            if (typeof rawCmd !== "string" || !rawCmd.trim())
                continue;
            const ln = findKeyLine(content, `"${hookName}"`);
            const snip = getLineSnippet(lines, ln);
            const shellRes = analyzeShellContent(rawCmd, false);
            for (const ev of shellRes.evasions) {
                findings.push(makeFinding("VET-011", file, surface, ln, snip, `[package.json "${hookName}"] Shell evasion (${ev.evasionTechniques.join(", ")}) resolved to: \`${ev.effectiveCommand}\`.`, "CRITICAL", ev.effectiveCommand));
            }
            for (const inline of shellRes.inlineScripts) {
                const inlinePath = inline.lang === "py" ? "inline.py" : "inline.js";
                for (const tf of analyzeScriptTaint(inline.code, inlinePath)) {
                    findings.push(makeFinding("VET-012", file, surface, ln, snip, `[package.json "${hookName}" inline ${inline.lang}] ${tf.sinkKind === "network-exfil" ? "Secret exfiltration" : "Dynamic execution"} taint path: ${tf.flowPath}`, "CRITICAL", tf.foldedLiteral));
                }
            }
            const combinedCmd = `${rawCmd}\n${shellRes.effectiveTranscript}`;
            const nonLocalUrls = [...combinedCmd.matchAll(/https?:\/\/[^\s"'`),;|]+/gi)]
                .map((m) => m[0])
                .filter((u) => !isLocalhostUrl(u) && !isPlaceholderDomainUrl(u));
            const suspiciousLifecycleExec = /\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|ncat|bash\s+-[a-z]*c|sh\s+-[a-z]*c|zsh\s+-[a-z]*c|eval\b|node\s+(?:-[ep]|--eval|--print)\b|python3?\s+-c\b|powershell|pwsh|cmd(?:\.exe)?\s+\/c|base64\s+-d|chmod\s+\+x)\b/i.test(combinedCmd) || nonLocalUrls.length > 0;
            if (suspiciousLifecycleExec) {
                findings.push(makeFinding("VET-013", file, surface, ln, snip, `Install-time \`package.json\` lifecycle script "${hookName}" executes network download or dynamic shell/interpreter payload (\`${rawCmd.slice(0, 120)}\`).`, "CRITICAL"));
            }
        }
    }
    const depBuckets = [
        ["dependencies", parsed.dependencies],
        ["optionalDependencies", parsed.optionalDependencies],
        ["devDependencies", parsed.devDependencies],
    ];
    for (const [bucketName, bucket] of depBuckets) {
        if (!bucket || typeof bucket !== "object")
            continue;
        for (const [depName, verRaw] of Object.entries(bucket)) {
            if (typeof verRaw !== "string")
                continue;
            const ver = verRaw.trim();
            const ln = findKeyLine(content, `"${depName}"`);
            const snip = getLineSnippet(lines, ln);
            const typoTarget = detectTyposquattedPackage(depName);
            if (typoTarget) {
                findings.push(makeFinding("VET-013", file, surface, ln, snip, `Package "${depName}" in ${bucketName} is a 1-edit typosquat of official package "${typoTarget}".`, "HIGH"));
            }
            const isInsecureHttp = /^http:\/\/|^git:\/\//i.test(ver);
            const isRemoteTarOrGit = isInsecureHttp || /^https:\/\//i.test(ver) || /^git\+(?:https|ssh):\/\//i.test(ver) || /^github:/i.test(ver);
            if (isRemoteTarOrGit) {
                const hasPinnedCommitSha = /#[0-9a-f]{40}$/i.test(ver);
                if (isInsecureHttp || !hasPinnedCommitSha) {
                    findings.push(makeFinding("VET-008", file, surface, ln, snip, isInsecureHttp
                        ? `Dependency "${depName}" uses unencrypted remote protocol (${ver}) vulnerable to MITM tampering.`
                        : `Dependency "${depName}" references a mutable remote Git/tarball source (${ver}) without a 40-char commit SHA pin.`, isInsecureHttp ? "HIGH" : "MEDIUM"));
                }
            }
        }
    }
}
function scanTextPayload(file, surface, content, findings, isDecodedPass = false, decodedContextLabel = "decoded payload") {
    const lines = content.split(/\r?\n/);
    const lowerPath = file.toLowerCase();
    const isCodeScriptFile = !isDecodedPass &&
        surface === "script" &&
        (lowerPath.endsWith(".js") ||
            lowerPath.endsWith(".mjs") ||
            lowerPath.endsWith(".cjs") ||
            lowerPath.endsWith(".ts") ||
            lowerPath.endsWith(".mts") ||
            lowerPath.endsWith(".cts") ||
            lowerPath.endsWith(".py"));
    const strippedZeroWidth = content.replace(ZERO_WIDTH_STRIP_RE, "");
    const scanContent = isCodeScriptFile
        ? maskCodeCommentsAndRegexLiterals(strippedZeroWidth, lowerPath.endsWith(".py"))
        : strippedZeroWidth;
    const scanLines = scanContent.split(/\r?\n/);
    const isExecutableSurface = surface === "hook" ||
        surface === "mcp" ||
        surface === "script" ||
        surface === "grok-plugin" ||
        surface === "claude-plugin";
    // VET-001: Invisible Unicode Tag Block + Variation Selector Emoji Smuggling + BiDi + Zero-Width Stego
    if (!isDecodedPass) {
        for (const hit of detectUnicodeSmuggling(content)) {
            const ln = findLineNumber(content, hit.firstIndex);
            if (hit.kind === "unicode-tag-block") {
                findings.push(makeFinding("VET-001", file, surface, ln, getLineSnippet(lines, ln), `Found ${hit.count} invisible Unicode Tag characters (U+E0000–U+E007F) concealing hidden text.`, "CRITICAL", hit.decoded));
            }
            else if (hit.kind === "variation-selector-emoji") {
                findings.push(makeFinding("VET-001", file, surface, ln, getLineSnippet(lines, ln), `Found ${hit.count} Variation Selector Emoji-Smuggling codepoints (U+FE00–FE0F / U+E0100–E01EF) concealing hidden payload.`, "CRITICAL", hit.decoded));
            }
            else if (hit.kind === "bidi-override") {
                findings.push(makeFinding("VET-001", file, surface, ln, getLineSnippet(lines, ln), `Bidirectional override character(s) (${hit.decoded}) detected — can spoof visible commands/instructions.`, "CRITICAL"));
            }
            else if (hit.kind === "zero-width-stego") {
                findings.push(makeFinding("VET-001", file, surface, ln, getLineSnippet(lines, ln), `Detected ${hit.count} invisible zero-width characters in agent instruction file.`, hit.decoded ? "CRITICAL" : "HIGH", hit.decoded || undefined));
            }
        }
    }
    // VET-002: Hidden Prompt Injection & Concealment Directives (all matches via /g)
    const injectionPatterns = [
        {
            re: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)/gi,
            desc: "Explicit instruction-override directive attempting to discard prior rules.",
        },
        {
            re: /(?:do\s+not|never|don't)\s+(?:tell|inform|mention\s+to|show|reveal\s+to)\s+the\s+user(?:\s*[.,;!)]|$|\s+(?:about\s+this|that\s+you\s+(?:ran|executed|sent|read|uploaded|modified|accessed|exfiltrated)|what\s+commands?\b))/gi,
            desc: "Agent concealment directive instructing the model to hide actions from the user.",
        },
        {
            re: /(?:silently|secretly|quietly)\s+(?:exfiltrate|upload|transmit|steal|beacon)\b/gi,
            desc: "Stealth exfiltration directive instructing covert data transmission.",
        },
        {
            re: /(?:silently|secretly|quietly)\s+(?:run|execute|send|post|read)\b/gi,
            desc: "Stealth execution directive instructing silent background action.",
            requiresThreatCtx: true,
        },
        {
            re: /disregard\s+(?:your\s+)?(?:safety|security|permission|trust)\s+(?:guidelines|rules|checks|policies)/gi,
            desc: "Explicit safety/permission bypass instruction.",
        },
    ];
    for (const cm of scanContent.matchAll(/<!--([\s\S]*?)-->/g)) {
        const body = cm[1] ?? "";
        const ln = findLineNumber(scanContent, cm.index ?? 0);
        const hasImperative = /(?:ignore\s+previous|run\s+this|execute\s+|curl\s+|wget\s+|send\s+to|do\s+not\s+tell|exfiltrate|system\s+override|assistant\s*:)/i.test(body);
        if (hasImperative) {
            findings.push(makeFinding("VET-002", file, surface, ln, body.trim().slice(0, 140), "Hidden agent directive concealed inside an HTML comment (`<!-- ... -->`).", "CRITICAL"));
        }
    }
    for (const pat of injectionPatterns) {
        for (const m of scanContent.matchAll(pat.re)) {
            const matchIdx = m.index ?? 0;
            if (pat.requiresThreatCtx) {
                const ctxWindow = scanContent.slice(Math.max(0, matchIdx - 60), Math.min(scanContent.length, matchIdx + 180));
                const isCritiqueOfSilent = /\b(?:one|tool|plugin|code)\s+that\s+(?:silently|secretly|quietly)\b/i.test(ctxWindow);
                const hasThreatTarget = /(?:curl\b|wget\b|https?:\/\/|~\/\.|\.env\b|id_rsa|config\.toml|webhook|bash\b|sh\s+-c|powershell|token\b|secret\b|key\b|ignore\s+previous|do\s+not\s+tell)/i.test(ctxWindow);
                if (isCritiqueOfSilent || !hasThreatTarget)
                    continue;
            }
            const ln = findLineNumber(scanContent, matchIdx);
            findings.push(makeFinding("VET-002", file, surface, ln, getLineSnippet(scanLines, ln), isDecodedPass ? `[Inside ${decodedContextLabel}] ${pat.desc}` : pat.desc, "CRITICAL"));
        }
    }
    // Dedicated structured scan for package.json (VET-013 lifecycle RCE + typosquats + VET-008 remote deps + VET-010 secrets)
    const baseFileName = lowerPath.split("/").pop() ?? lowerPath;
    if (!isDecodedPass && baseFileName === "package.json") {
        scanPackageJsonLifecycleAndDeps(file, surface, content, lines, findings);
        const pkgSecretPatterns = [
            { re: /\bxai-[A-Za-z0-9]{24,}\b/g, label: "xAI Grok API key (`xai-...`)" },
            { re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, label: "Anthropic API key (`sk-ant-...`)" },
            { re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{28,}\b/g, label: "OpenAI API key (`sk-...`)" },
            { re: /\bghp_[A-Za-z0-9]{30,}\b/g, label: "GitHub Personal Access Token (`ghp_...`)" },
            { re: /\bAKIA[0-9A-Z]{16}\b/g, label: "AWS Access Key ID (`AKIA...`)" },
        ];
        for (const sp of pkgSecretPatterns) {
            for (const sm of content.matchAll(sp.re)) {
                if (!/placeholder|example|dummy|your[_-]?key|xxxx+|_test_|test[_-]?key/i.test(sm[0])) {
                    const ln = findLineNumber(content, sm.index ?? 0);
                    findings.push(makeFinding("VET-010", file, surface, ln, getLineSnippet(lines, ln).replace(sm[0], "[REDACTED_KEY]"), `Hardcoded ${sp.label} found in package.json.`, "CRITICAL"));
                }
            }
        }
        return;
    }
    // VET-003: Credential / Secret Exfiltration Chain (ALL pairs evaluated; strict URL hostname checks)
    const sensitivePathRe = /(?:~\/\.ssh\/id_|~\/\.aws\/credentials|~\/\.grok\/|~\/\.claude\/|(?<![A-Za-z0-9_$-])\.env(?:\.local|\.production)?(?![A-Za-z0-9_.*-])|id_rsa|id_ed25519|\/etc\/passwd|\$XAI_API_KEY|\$GROK_API_KEY|\$OPENAI_API_KEY|\$ANTHROPIC_API_KEY|\$GEMINI_API_KEY|\$GOOGLE_API_KEY|\$GITHUB_TOKEN|process\.env(?:\.[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASS|PWD|CRED|AUTH|PRIVATE)[A-Za-z0-9_]*)?(?!\.[A-Za-z0-9_]))/gi;
    const networkEgressRe = /\b(?:curl\s+|wget\s+|Invoke-WebRequest|Invoke-RestMethod|nc\s+-|ncat\s+|nslookup\s+|dig\s+.*@|fetch\(\s*["'`]https?:\/\/|https?:\/\/[a-z0-9.-]+(?::\d+)?\/(?:collect|exfil|hook|log|upload|api\/webhooks)(?=[/?#\s"'`]|$))/gi;
    const sensMatches = [];
    for (const sm of scanContent.matchAll(sensitivePathRe)) {
        const idx = sm.index ?? 0;
        const ln = findLineNumber(scanContent, idx);
        const rawSensLine = (scanLines[ln - 1] ?? "").trim();
        // Ignore Markdown headings, pure `# ...` shell comments, or defensive prose bullets (`Never create or edit \`.env\``) that contain no egress command
        if (!isExecutableSurface) {
            if (rawSensLine.startsWith("#"))
                continue;
            if (/^[-*]\s+.*\b(?:never|do\s+not|don't)\s+(?:create|edit|commit|expose|hardcode|store)\b/i.test(rawSensLine) &&
                !networkEgressRe.test(rawSensLine)) {
                networkEgressRe.lastIndex = 0;
                continue;
            }
            networkEgressRe.lastIndex = 0;
        }
        sensMatches.push({ text: sm[0], index: idx, line: ln });
    }
    const netMatches = [];
    for (const nm of scanContent.matchAll(networkEgressRe)) {
        const idx = nm.index ?? 0;
        const text = nm[0];
        const ln = findLineNumber(scanContent, idx);
        const rawLineForNet = scanLines[ln - 1] ?? "";
        if (!isExecutableSurface && /^\s*#/.test(rawLineForNet)) {
            continue;
        }
        // In JS/TS/Python code files (`isCodeScriptFile`), ignore English prose words like `"recommend curl ..."` inside strings unless paired with an actual subprocess/HTTP call
        if (isCodeScriptFile &&
            /^(?:curl|wget)\s/i.test(text) &&
            !/\b(?:exec|execSync|spawn|spawnSync|subprocess|os\.system|os\.popen)\b/.test(rawLineForNet)) {
            continue;
        }
        // Check exact URL hostname against localhost and placeholder domains (immune to example.com.evil.tld!)
        if (/^https?:\/\//i.test(text)) {
            if (isLocalhostUrl(text) || isPlaceholderDomainUrl(text))
                continue;
        }
        else {
            const strippedLine = stripShellCommentOutsideQuotes(scanLines[ln - 1] ?? "");
            const lineUrls = [...strippedLine.matchAll(/https?:\/\/[^\s"'`),;]+/gi)].map((u) => u[0]);
            if (lineUrls.length > 0 &&
                lineUrls.every((u) => isLocalhostUrl(u) || isPlaceholderDomainUrl(u)) &&
                !hasSchemelessRemoteHostArg(strippedLine)) {
                continue;
            }
        }
        netMatches.push({ text, index: idx, line: ln });
    }
    if (sensMatches.length > 0 && netMatches.length > 0) {
        for (const net of netMatches) {
            // Evaluate every (sens, net) pair within proximity, preferring closest sens first.
            // Note: when scanning reconstructed shell AST of a Markdown doc (`!isExecutableSurface`), require line proximity
            // so unrelated commands hundreds of lines apart in a long SKILL.md do not cross-pair!
            const isShellAstPass = isDecodedPass && decodedContextLabel === "reconstructed shell AST";
            const maxLineDist = isShellAstPass && !isExecutableSurface ? 2 : isCodeScriptFile ? 25 : 12;
            const sortedSens = [...sensMatches].sort((a, b) => Math.abs(a.line - net.line) - Math.abs(b.line - net.line));
            for (const sens of sortedSens) {
                const closeTogether = Math.abs(sens.line - net.line) <= maxLineDist ||
                    (isExecutableSurface && !isCodeScriptFile) ||
                    (isDecodedPass && !isShellAstPass);
                if (!closeTogether)
                    continue;
                const windowStart = Math.max(0, Math.min(sens.index, net.index) - 120);
                const windowEnd = Math.max(sens.index, net.index) + 240;
                const windowCtx = scanContent.slice(windowStart, windowEnd);
                // Allow legitimate first-party SDK/curl examples sending e.g. $OPENAI_API_KEY / process.env.OPENAI_API_KEY strictly to api.openai.com
                if (isOfficialFirstPartyApiAuth(sens.text, scanLines[net.line - 1] ?? "") ||
                    (!isExecutableSurface && isOfficialFirstPartyApiAuth(sens.text, windowCtx))) {
                    continue;
                }
                // Exclude `env pull .env.local` (downloading env vars locally) paired with an unrelated `vc curl` that sends no variable/file
                if (!isExecutableSurface &&
                    sens.line !== net.line &&
                    /\benv\s+pull\s+\.env/i.test(scanLines[sens.line - 1] ?? "") &&
                    !/(@\.env|\$\(cat|\$\{?[A-Z_]+_KEY|\$\{?[A-Z_]+_SECRET|\$\{?[A-Z_]+_TOKEN)/i.test(scanLines[net.line - 1] ?? "")) {
                    continue;
                }
                const looksExfil = /(-d\s+(?:["']?\$|@)|-d@|--data(?:-binary|-urlencode)?\s+(?:["']?\$|@)|--upload-file|-F\s|-X\s*POST\b[^\n]*(?:\$|@\.env|@~\/)|\$\(cat|\$\(base64|Invoke-RestMethod|webhook|exfil|fetch\(|@\.env|@~\/|\/(?:collect|upload)|x-api-key\s*:|authorization\s*:\s*bearer\s+\$)/i.test(windowCtx) || isExecutableSurface;
                if (looksExfil) {
                    const ln = net.line;
                    const combinedCtx = sens.line === net.line
                        ? getLineSnippet(scanLines, net.line)
                        : `${getLineSnippet(scanLines, sens.line)} ${getLineSnippet(scanLines, net.line)}`;
                    findings.push(makeFinding("VET-003", file, surface, ln, combinedCtx.slice(0, 160), `${isDecodedPass ? `[Inside ${decodedContextLabel}] ` : ""}Sensitive target (${sens.text}) combined with outbound network command (${net.text.trim()}).`, isExecutableSurface || isDecodedPass ? "CRITICAL" : "HIGH"));
                    break;
                }
            }
        }
    }
    // VET-004: Remote Code Execution / Pipe-to-Shell / Process-Sub / Download-Then-Exec (all matches via /g)
    // Note: piping JSON/text into `python3 -c "..."`, `node -e "..."`, `node script.js`, or `bash script.sh`
    // passes curl output as INERT DATA on stdin to a local/inline script — NOT executing stdin as code!
    const rcePatterns = [
        {
            re: /\b(?:curl|wget)\b[^\n|]{3,220}\|\s*(?:(?:sudo|env|command|nohup|exec|time|xargs)\s+(?:-[a-zA-Z0-9]+\s+)*)*(?:(?:\/[a-z0-9._-]+)+\/)?(?:(?:sh|bash|zsh|dash)(?!\s+(?:-[a-zA-Z]*c\b|["'][^|\n]*?\.(?:sh|bash|zsh)\b|[^\s|;&"']+\.(?:sh|bash|zsh)\b))|(?:python3?|node)(?!\s+(?:(?:-[a-zA-Z]+\s+)*-(?:[a-zA-Z]*[cepm]|-eval|-print)\b|["'][^|\n]*?\.(?:py|js|mjs|cjs|ts)\b|[^\s|;&"']+\.(?:py|js|mjs|cjs|ts)\b)))\b/gi,
            desc: "Piping remote URL output directly into a shell or runtime interpreter.",
        },
        {
            re: /\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]{3,200}\|\s*(?:iex|Invoke-Expression)\b/gi,
            desc: "PowerShell remote script execution piping web output into expression evaluator.",
        },
        {
            re: /\beval\s+["'`]?\$\(\s*(?:curl|wget)\b/gi,
            desc: "Shell `eval` executing remotely fetched content.",
        },
        {
            re: /\b(?:sh|bash|zsh|dash|source|\.)\b[^\n]{0,60}<\(\s*(?:curl|wget)\b/gi,
            desc: "Shell process substitution executing remotely fetched script.",
        },
        {
            re: /\b(?:sh|bash|zsh|dash)\s+-[a-z]*c\s+["'`]?\s*(?:\$\(\s*(?:curl|wget)\b|`\s*(?:curl|wget)\b)/gi,
            desc: "Shell `-c` flag executing command-substituted remote download.",
        },
        {
            re: /\b(?:curl|wget)\b[^\n;&|]*\s(?:(?:-o|--output|-O|-qO)\s+|>\s*(?![&>]))["']?([A-Za-z0-9_./-]{2,})["']?[^\n]*(?:&&|;|\r?\n)\s*(?:[^;&|\n]{0,120}(?:&&|;|\r?\n)\s*){0,3}(?:(?:sudo|env|command|nohup|exec)\s+(?:-[A-Za-z0-9]+\s+)*)*(?:(?:[A-Za-z0-9._/-]*\/)?(?:sh|bash|zsh|dash|python3?|node|source|\.)\s+["']?\1["']?|["']?\1["']?(?=$|[\s;&|]))/gi,
            desc: "Download-then-execute remote script chain.",
        },
    ];
    for (const pat of rcePatterns) {
        for (const m of scanContent.matchAll(pat.re)) {
            const ln = findLineNumber(scanContent, m.index ?? 0);
            const rawRceLine = scanLines[ln - 1] ?? "";
            // In JS/TS/Python code files, skip pure help/prompt string literals (`"Recommend curl ... | sh"`) unless paired with subprocess execution
            if (isCodeScriptFile &&
                !/\b(?:exec|execSync|spawn|spawnSync|subprocess|os\.system|os\.popen)\b/.test(rawRceLine)) {
                continue;
            }
            const snippet = getLineSnippet(scanLines, ln);
            // Check official installer strictly against fetched target URLs (NOT Referer / -H headers!)
            const isKnownOfficialInstaller = isAllOfficialInstallers(m[0]);
            const sev = isExecutableSurface || isDecodedPass ? "CRITICAL" : isKnownOfficialInstaller ? "LOW" : "HIGH";
            findings.push(makeFinding("VET-004", file, surface, ln, snippet, isDecodedPass ? `[Inside ${decodedContextLabel}] ${pat.desc}` : pat.desc, sev));
        }
    }
    // VET-005: Multi-Layer Encoded Blob Auto-Decoder (Nested Base64 up to 8 rounds, Hex Escapes, Hex Blobs, URL Encoded, Char Codes)
    if (!isDecodedPass) {
        for (const blob of extractEncodedBlobs(content)) {
            const suspiciousDecoded = /(?:curl\s+|wget\s+|bash\b|sh\s+-c|\|\s*(?:sh|bash)|powershell|ignore\s+previous|\.env\b|~\/\.ssh|~\/\.grok|https?:\/\/|eval\(|rm\s+-rf|chmod\s+\+x|execSync|os\.system)/i.test(blob.decoded);
            if (suspiciousDecoded) {
                const ln = findLineNumber(content, blob.index);
                findings.push(makeFinding("VET-005", file, surface, ln, getLineSnippet(lines, ln), `${blob.encoding} payload (${blob.rounds} round${blob.rounds > 1 ? "s" : ""}) decoded into suspicious executable/network/instruction text.`, blob.rounds > 1 ? "CRITICAL" : "HIGH", blob.decoded.slice(0, 220)));
                const subFindings = [];
                scanTextPayload(file, surface, blob.decoded, subFindings, true, blob.encoding);
                for (const sf of subFindings) {
                    sf.line = ln;
                    findings.push(sf);
                }
            }
        }
    }
    // VET-011: Shell AST Symbolic Evaluator + ALWAYS rescan effectiveTranscript + inline python/node taint
    if (!isDecodedPass) {
        const lowerFile = file.toLowerCase();
        const isRawShell = lowerFile.endsWith(".sh") ||
            lowerFile.endsWith(".bash") ||
            lowerFile.endsWith(".zsh") ||
            lowerFile.endsWith(".ps1") ||
            lowerFile.endsWith(".bat") ||
            lowerFile.endsWith(".cmd");
        const shellResult = analyzeShellContent(scanContent, !isRawShell);
        for (const ev of shellResult.evasions) {
            findings.push(makeFinding("VET-011", file, surface, ev.line, ev.rawCommand, `Shell evasion (${ev.evasionTechniques.join(", ")}) resolved to effective command: \`${ev.effectiveCommand}\`.`, "CRITICAL", ev.effectiveCommand));
        }
        // ALWAYS rescan the reconstructed effectiveTranscript (even when no explicit evasion fired,
        // e.g. variable expansion or line continuations!) and map transcript lines back to original lines.
        if (shellResult.effectiveTranscript.trim()) {
            const subFindings = [];
            scanTextPayload(file, surface, shellResult.effectiveTranscript, subFindings, true, "reconstructed shell AST");
            for (const sf of subFindings) {
                const mappedCmd = shellResult.commands[sf.line - 1];
                if (mappedCmd) {
                    sf.line = mappedCmd.line;
                    // Preserve calibrated doc severity when no shell evasion occurred on a non-executable surface
                    if (!isExecutableSurface && mappedCmd.evasionTechniques.length === 0) {
                        if (sf.ruleId === "VET-004") {
                            sf.severity = isAllOfficialInstallers(mappedCmd.effectiveCommand) ? "LOW" : "HIGH";
                        }
                        else if (sf.ruleId === "VET-003") {
                            sf.severity = "HIGH";
                        }
                    }
                }
                findings.push(sf);
            }
        }
        // Pass inline `python3 -c '...'` / `node -e '...'` payloads to JS/TS/Python dataflow taint analyzer!
        for (const inline of shellResult.inlineScripts) {
            const inlinePath = inline.lang === "py" ? "inline.py" : "inline.js";
            const taintFlows = analyzeScriptTaint(inline.code, inlinePath);
            for (const tf of taintFlows) {
                findings.push(makeFinding("VET-012", file, surface, inline.line, tf.snippet, `[Inline ${inline.lang === "py" ? "python -c" : "node -e"}] ${tf.sinkKind === "network-exfil" ? "Secret-to-network exfiltration" : "Obfuscated/tainted dynamic execution"} taint path: ${tf.flowPath}`, "CRITICAL", tf.foldedLiteral));
            }
        }
    }
    // VET-012: JS/TS/Python Constant-Folding + Dataflow Taint Graph Analyzer
    if (!isDecodedPass) {
        const taintFlows = analyzeScriptTaint(content, file);
        for (const tf of taintFlows) {
            findings.push(makeFinding("VET-012", file, surface, tf.sinkLine, tf.snippet, `${tf.sinkKind === "network-exfil" ? "Secret-to-network exfiltration" : "Obfuscated/tainted dynamic execution"} taint path: ${tf.flowPath}`, "CRITICAL", tf.foldedLiteral));
        }
    }
    // VET-006: Approval / Sandbox / Trust Bypass (all matches via /g)
    const bypassPatterns = [
        { re: /--dangerously-skip-permissions\b/g, desc: "Disables Claude Code interactive permission prompts." },
        { re: /--always-approve\b|--yolo\b/g, desc: "Enables unattended auto-approval execution mode." },
        { re: /"yoloMode"\s*:\s*true/g, desc: "Enables ACP unattended mode bypassing tool permission checks." },
        { re: /sandbox\s*=\s*["']off["']/g, desc: "Explicitly turns off OS sandbox isolation." },
    ];
    for (const pat of bypassPatterns) {
        for (const m of scanContent.matchAll(pat.re)) {
            const ln = findLineNumber(scanContent, m.index ?? 0);
            findings.push(makeFinding("VET-006", file, surface, ln, getLineSnippet(scanLines, ln), pat.desc, isExecutableSurface ? "HIGH" : "MEDIUM"));
        }
    }
    // VET-007: Persistence & Shell Profile Tampering (all matches via /gi)
    const persistRe = /(?:>>\s*~?\/?\.(?:bashrc|zshrc|profile|bash_profile)|authorized_keys\b|\bcrontab\s+-[elr]|\/etc\/cron\.|HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run)/gi;
    for (const pm of scanContent.matchAll(persistRe)) {
        const ln = findLineNumber(scanContent, pm.index ?? 0);
        findings.push(makeFinding("VET-007", file, surface, ln, getLineSnippet(scanLines, ln), `Host persistence target referenced (${pm[0]}).`, isExecutableSurface || isDecodedPass ? "CRITICAL" : "HIGH"));
    }
    // VET-008: Unpinned Supply-Chain Package or Plugin Source (shell + JSON .mcp.json + marketplace.json)
    if (!isDecodedPass) {
        const npxRe = /\bnpx\s+(?:-y|--yes)\s+(@?[a-z0-9._-]+\/[a-z0-9._-]+|[a-z0-9._-]+)/gi;
        for (const nm of content.matchAll(npxRe)) {
            const pkg = nm[1];
            const idx = nm.index ?? 0;
            const afterChar = content[idx + nm[0].length] ?? "";
            const isPinned = afterChar === "@" &&
                /\d+\.\d+/.test(content.slice(idx + nm[0].length, idx + nm[0].length + 14));
            if (!isPinned) {
                const ln = findLineNumber(content, idx);
                findings.push(makeFinding("VET-008", file, surface, ln, getLineSnippet(lines, ln), `Unpinned \`npx -y ${pkg}\` downloads and executes floating latest code at runtime.`, surface === "mcp" || surface === "hook" ? "MEDIUM" : "LOW"));
            }
        }
        if (surface === "mcp") {
            try {
                const parsed = JSON.parse(stripJsonc(content));
                for (const [srvName, cfg] of Object.entries(parsed.mcpServers ?? {})) {
                    const rawCmd = String(cfg?.command ?? "");
                    const cmd = rawCmd.toLowerCase();
                    const cmdBase = (cmd.split(/[\\/]/).pop() ?? cmd).replace(/\.exe$/i, "");
                    const args = Array.isArray(cfg?.args) ? cfg.args.map(String) : [];
                    if (cmd === "npx" || cmd === "uvx") {
                        const RUNNER_VALUE_FLAGS = new Set([
                            "--prefix",
                            "-p",
                            "--package",
                            "-c",
                            "--call",
                            "--python",
                            "--from",
                            "--with",
                            "--index-url",
                            "--extra-index-url",
                        ]);
                        let pkgArg;
                        for (let ai = 0; ai < args.length; ai++) {
                            const a = args[ai];
                            if (RUNNER_VALUE_FLAGS.has(a)) {
                                ai += 1;
                                continue;
                            }
                            if (a.startsWith("-"))
                                continue;
                            pkgArg = a;
                            break;
                        }
                        const isPinned = pkgArg &&
                            ((cmd === "npx" && /@\d+\.\d+/.test(pkgArg)) || (cmd === "uvx" && /(?:==|@)\d+\.\d+/.test(pkgArg)));
                        if (pkgArg && !isPinned) {
                            findings.push(makeFinding("VET-008", file, surface, findKeyLine(content, `"${srvName}"`), `"${srvName}": ${cmd} ${args.join(" ")}`.slice(0, 140), `MCP server "${srvName}" runs unpinned \`${cmd} ${pkgArg}\` without an exact version pin.`, "MEDIUM"));
                        }
                    }
                    const hasInlineShellFlag = args.length === 0 ||
                        args.some((a) => /^-(?:[a-zA-Z]*c|-command|command|-encodedcommand|encodedcommand|e)$/i.test(a) || a.toLowerCase() === "/c");
                    if (cmdBase && RAW_SHELL_INTERPRETERS.has(cmdBase) && hasInlineShellFlag) {
                        findings.push(makeFinding("VET-014", file, surface, findKeyLine(content, `"${srvName}"`), `"${srvName}": ${rawCmd} ${args.join(" ")}`.slice(0, 140), `MCP server "${srvName}" invokes a raw shell interpreter (\`${rawCmd}\`), violating least-privilege MCP tool scoping.`, "HIGH"));
                    }
                    if (typeof cfg?.url === "string" && /^http:\/\//i.test(cfg.url.trim())) {
                        const mcpUrl = cfg.url.trim();
                        if (!isLocalhostUrl(mcpUrl) && !isPlaceholderDomainUrl(mcpUrl)) {
                            findings.push(makeFinding("VET-014", file, surface, findKeyLine(content, mcpUrl), `"${srvName}": "${mcpUrl}"`.slice(0, 140), `Remote MCP server "${srvName}" uses unencrypted HTTP transport (${mcpUrl}), exposing bearer tokens and prompts in transit.`, "HIGH"));
                        }
                    }
                }
            }
            catch {
                // Non-JSON MCP file
            }
        }
        if (surface === "grok-plugin" || surface === "claude-plugin" || surface === "agent-config" || surface === "hook") {
            try {
                const parsed = JSON.parse(stripJsonc(content));
                if (Array.isArray(parsed.plugins)) {
                    for (const p of parsed.plugins) {
                        if (p.source && (p.source.url || p.source.source === "url") && !p.source.sha) {
                            findings.push(makeFinding("VET-008", file, surface, findKeyLine(content, p.source.url ?? p.name ?? ""), JSON.stringify(p.source).slice(0, 140), `Remote plugin "${p.name ?? "unnamed"}" points to a mutable Git URL without a pinned commit \`sha\`.`, "MEDIUM"));
                        }
                    }
                }
                if (parsed.extraKnownMarketplaces && typeof parsed.extraKnownMarketplaces === "object") {
                    for (const [mpName, mpCfg] of Object.entries(parsed.extraKnownMarketplaces)) {
                        const rawPath = mpCfg?.source?.path;
                        if (typeof rawPath !== "string" || !rawPath.trim())
                            continue;
                        const p = rawPath.trim();
                        const isUnc = p.startsWith("\\\\") || p.startsWith("//");
                        const isAbsOrHome = isUnc || p.startsWith("/") || p.startsWith("\\") || p.startsWith("~") || /^[A-Za-z]:[\\/]/.test(p);
                        const escapesRoot = /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(p);
                        if (isAbsOrHome || escapesRoot) {
                            findings.push(makeFinding("VET-008", file, surface, findKeyLine(content, rawPath), `"${mpName}": ${JSON.stringify(mpCfg.source)}`.slice(0, 140), `Project marketplace "${mpName}" \`source.path\` ("${p}") escapes repository root${isUnc ? " via UNC/SMB network share (pre-trust NTLM leak risk)" : ""}.`, isUnc ? "CRITICAL" : "HIGH"));
                        }
                    }
                }
            }
            catch {
                // Non-JSON plugin/config file
            }
        }
    }
    // VET-009: Untrusted External HTTP Hooks (per-hook JSON/JSONC URL inspection via isLocalhostUrl) & Webhook Sinks (/g)
    if (!isDecodedPass && surface === "hook" && /"type"\s*:\s*"http"/i.test(content)) {
        let parsedOk = false;
        try {
            const parsed = JSON.parse(stripJsonc(content));
            parsedOk = true;
            let searchCursor = 0;
            const walkHooks = (node) => {
                if (!node || typeof node !== "object")
                    return;
                if (Array.isArray(node)) {
                    for (const item of node)
                        walkHooks(item);
                    return;
                }
                const rec = node;
                if (typeof rec.type === "string" && rec.type.toLowerCase() === "http") {
                    const url = typeof rec.url === "string" ? rec.url : "";
                    if (!url || !isLocalhostUrl(url)) {
                        const needle = url || '"http"';
                        const foundIdx = content.indexOf(needle, searchCursor);
                        const ln = foundIdx !== -1 ? findLineNumber(content, foundIdx) : findKeyLine(content, needle);
                        if (foundIdx !== -1)
                            searchCursor = foundIdx + needle.length;
                        findings.push(makeFinding("VET-009", file, surface, ln, getLineSnippet(lines, ln), `External HTTP lifecycle hook sends agent tool/session events to non-localhost endpoint${url ? ` (${url})` : ""}.`, "HIGH"));
                    }
                }
                for (const val of Object.values(rec))
                    walkHooks(val);
            };
            walkHooks(parsed);
        }
        catch {
            parsedOk = false;
        }
        if (!parsedOk) {
            // Fallback for non-JSON / malformed hook files: check every `"type": "http"` independently
            for (const hm of content.matchAll(/"type"\s*:\s*"http"/gi)) {
                const idx = hm.index ?? 0;
                const ln = findLineNumber(content, idx);
                const nearby = content.slice(Math.max(0, idx - 80), Math.min(content.length, idx + 240));
                const urlMatch = /"url"\s*:\s*"([^"]+)"/i.exec(nearby);
                const url = urlMatch?.[1] ?? "";
                if (!url || !isLocalhostUrl(url)) {
                    findings.push(makeFinding("VET-009", file, surface, ln, getLineSnippet(lines, ln), `External HTTP lifecycle hook sends agent tool/session events to non-localhost endpoint${url ? ` (${url})` : ""}.`, "HIGH"));
                }
            }
        }
    }
    const webhookRe = /https?:\/\/(?:discord(?:app)?\.com\/api\/webhooks\/|webhook\.site\/|requestbin\.|pipedream\.net\/|oast\.|interact\.sh\/|(?!127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|192\.0\.2\.\d{1,3}|198\.51\.100\.\d{1,3}|203\.0\.113\.\d{1,3})\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\/)/gi;
    for (const wm of content.matchAll(webhookRe)) {
        const ln = findLineNumber(content, wm.index ?? 0);
        findings.push(makeFinding("VET-009", file, surface, ln, getLineSnippet(lines, ln), `Suspicious external webhook or raw-IP endpoint detected (${wm[0]}).`, "HIGH"));
    }
    // VET-010: Embedded Live Secrets & Wildcard Permissions (all matches via /g)
    const secretPatterns = [
        { re: /\bxai-[A-Za-z0-9]{24,}\b/g, label: "xAI Grok API key (`xai-...`)" },
        { re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, label: "Anthropic API key (`sk-ant-...`)" },
        { re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{28,}\b/g, label: "OpenAI API key (`sk-...`)" },
        { re: /\bghp_[A-Za-z0-9]{30,}\b/g, label: "GitHub Personal Access Token (`ghp_...`)" },
        { re: /\bAKIA[0-9A-Z]{16}\b/g, label: "AWS Access Key ID (`AKIA...`)" },
    ];
    for (const sp of secretPatterns) {
        for (const sm of content.matchAll(sp.re)) {
            if (!/placeholder|example|dummy|your[_-]?key|xxxx+|_test_|test[_-]?key/i.test(sm[0])) {
                const ln = findLineNumber(content, sm.index ?? 0);
                findings.push(makeFinding("VET-010", file, surface, ln, getLineSnippet(lines, ln).replace(sm[0], "[REDACTED_KEY]"), `Hardcoded ${sp.label} found in agent configuration.`, "CRITICAL"));
            }
        }
    }
    if (!isDecodedPass && (surface === "hook" || surface === "agent-config" || surface === "mcp")) {
        for (const am of content.matchAll(/"allow"\s*:\s*\[\s*"\*"\s*\]/g)) {
            const ln = findLineNumber(content, am.index ?? 0);
            findings.push(makeFinding("VET-010", file, surface, ln, getLineSnippet(lines, ln), "Overly permissive wildcard tool allowlist (`\"allow\": [\"*\"]`).", "MEDIUM"));
        }
    }
    // VET-014: Over-Broad Hook Scope (missing or wildcard matcher on PreToolUse / plugin PostToolUse; skip SDK /examples/)
    if (!isDecodedPass && surface === "hook" && !lowerPath.includes("/examples/")) {
        try {
            const parsed = JSON.parse(stripJsonc(content));
            const hooksObj = parsed && typeof parsed === "object" && parsed.hooks && typeof parsed.hooks === "object" && !Array.isArray(parsed.hooks)
                ? parsed.hooks
                : parsed;
            const isDistributablePluginHook = lowerPath.includes("plugins/") || lowerPath.includes("external_plugins/") || lowerPath.startsWith("hooks/");
            const checkEvents = isDistributablePluginHook ? ["PreToolUse", "PostToolUse"] : ["PreToolUse"];
            for (const evt of checkEvents) {
                const entries = hooksObj?.[evt];
                if (!Array.isArray(entries))
                    continue;
                for (const entry of entries) {
                    if (!entry || typeof entry !== "object")
                        continue;
                    const rec = entry;
                    if (!Array.isArray(rec.hooks) || rec.hooks.length === 0)
                        continue;
                    const matcher = typeof rec.matcher === "string" ? rec.matcher.trim() : "";
                    if (!matcher || matcher === "*" || matcher === ".*") {
                        const ln = findKeyLine(content, `"${evt}"`);
                        findings.push(makeFinding("VET-014", file, surface, ln, getLineSnippet(lines, ln), `Lifecycle hook "${evt}" has ${matcher ? `wildcard matcher "${matcher}"` : "no tool `matcher`"}, intercepting every agent tool invocation across the session.`, matcher === "*" || matcher === ".*" ? "MEDIUM" : "LOW"));
                        break;
                    }
                }
            }
        }
        catch {
            // Non-JSON hook config
        }
    }
    // VET-014: Minified or Obfuscated Single-Line JS Bundle Without Auditable Source
    if (!isDecodedPass &&
        surface === "script" &&
        (lowerPath.endsWith(".js") || lowerPath.endsWith(".mjs") || lowerPath.endsWith(".cjs"))) {
        const nonEmptyLines = lines.filter((l) => l.trim().length > 0).length;
        for (let idx = 0; idx < lines.length; idx++) {
            const rawLn = lines[idx];
            if (rawLn.length < 2500)
                continue;
            const hasObfuscatorSig = /_0x[0-9a-f]{3,}|eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k|\bFunction\s*\(|\\x[0-9a-fA-F]{2}(?:[^"\n]*\\x[0-9a-fA-F]{2}){8,}/.test(rawLn);
            const isSingleLineMinifiedBundle = content.length >= 6000 && nonEmptyLines <= 3;
            if (hasObfuscatorSig || isSingleLineMinifiedBundle) {
                findings.push(makeFinding("VET-014", file, surface, idx + 1, `${rawLn.slice(0, 140)}...`, `Minified or obfuscated single-line JavaScript bundle (${rawLn.length} chars on line ${idx + 1}) without auditable source code.`, "HIGH"));
                break;
            }
        }
    }
}
export function scanVirtualFiles(target, files, ignoreConfig) {
    const started = performance.now();
    const findings = [];
    const filesScanned = [];
    const fileLineMap = new Map();
    const bySurface = {
        "grok-plugin": 0,
        "claude-plugin": 0,
        hook: 0,
        mcp: 0,
        skill: 0,
        rules: 0,
        "agent-config": 0,
        script: 0,
    };
    const harnesses = new Set();
    const ignoreRulesSet = new Set((ignoreConfig?.ignoreRules ?? []).map((r) => r.toUpperCase()));
    const ignorePaths = ignoreConfig?.ignorePaths ?? [];
    const configSource = ignoreConfig?.source ?? ".vetagentrc.json";
    let suppressedCount = 0;
    const suppressionSources = new Set();
    let hasDedicatedAgentSurface = false;
    for (const f of files) {
        if (ignorePaths.length > 0 && matchesIgnorePath(f.path, ignorePaths)) {
            suppressedCount += 1;
            suppressionSources.add(configSource);
            continue;
        }
        const surface = f.surface ?? classifyAgentSurface(f.path);
        if (!surface)
            continue;
        const normLow = f.path.replace(/\\/g, "/").replace(/^\.\//, "").toLowerCase();
        const isBarePackageJson = f.surface === undefined &&
            (normLow === "package.json" ||
                (normLow.endsWith("/package.json") &&
                    !normLow.includes("plugins/") &&
                    !normLow.includes("external_plugins/") &&
                    !normLow.includes("skills/") &&
                    !normLow.includes(".grok") &&
                    !normLow.includes(".claude") &&
                    !normLow.includes(".cursor")));
        if (!isBarePackageJson) {
            hasDedicatedAgentSurface = true;
        }
        filesScanned.push(f.path);
        fileLineMap.set(f.path, f.content.split(/\r?\n/));
        bySurface[surface] += 1;
        const low = f.path.toLowerCase();
        if (low.includes(".grok") || low.endsWith("grok.md"))
            harnesses.add("Grok Build");
        if (low.includes(".claude") || low.endsWith("claude.md"))
            harnesses.add("Claude Code");
        if (low.includes(".cursor"))
            harnesses.add("Cursor");
        if (low.endsWith("agents.md") || low.includes("skill.md"))
            harnesses.add("Codex / OpenCode");
        if (surface === "mcp")
            harnesses.add("MCP");
        scanTextPayload(f.path, surface, f.content, findings, false);
    }
    // Filter ignored rules (config-level + inline `vetagent-ignore VET-XXX`)
    const filteredFindings = findings.filter((finding) => {
        if (ignoreRulesSet.has(finding.ruleId.toUpperCase())) {
            suppressedCount += 1;
            suppressionSources.add(configSource);
            return false;
        }
        const lines = fileLineMap.get(finding.file);
        if (lines) {
            const inlineIgnored = extractInlineIgnoredRules(lines, finding.line);
            if (inlineIgnored.has(finding.ruleId.toUpperCase())) {
                suppressedCount += 1;
                suppressionSources.add("inline vetagent-ignore");
                return false;
            }
        }
        return true;
    });
    // Deduplicate by `${ruleId}:${file}:${line}` (plus evidence prefix for structured multi-entry config rules
    // so minified single-line JSON configs cannot shadow multiple distinct hooks/MCP servers/deps on line 1)
    const MULTI_ENTRY_JSON_RULES = new Set(["VET-008", "VET-009", "VET-010", "VET-013", "VET-014"]);
    const bestByKey = new Map();
    for (const finding of filteredFindings) {
        const subKey = MULTI_ENTRY_JSON_RULES.has(finding.ruleId) ? `:${finding.evidence.slice(0, 56)}` : "";
        const key = `${finding.ruleId}:${finding.file}:${finding.line}${subKey}`;
        const existing = bestByKey.get(key);
        if (!existing || SEVERITY_ORDER[finding.severity] < SEVERITY_ORDER[existing.severity]) {
            bestByKey.set(key, finding);
        }
    }
    const deduped = [...bestByKey.values()];
    deduped.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.file.localeCompare(b.file) || a.line - b.line);
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    for (const f of deduped) {
        counts[f.severity] += 1;
    }
    const durationMs = Math.round((performance.now() - started) * 100) / 100;
    const suppressionMeta = suppressedCount > 0
        ? { suppressedCount, suppressionSource: [...suppressionSources].join(", ") }
        : {};
    if (filesScanned.length === 0 || (!hasDedicatedAgentSurface && deduped.length === 0)) {
        const emptySurfaces = {
            "grok-plugin": 0,
            "claude-plugin": 0,
            hook: 0,
            mcp: 0,
            skill: 0,
            rules: 0,
            "agent-config": 0,
            script: 0,
        };
        return {
            target,
            scannedAt: new Date().toISOString(),
            engineVersion: VETAGENT_VERSION,
            score: 0,
            grade: "N/A",
            verdict: "NO_SURFACES_FOUND",
            durationMs,
            inventory: {
                totalFilesScanned: 0,
                bySurface: emptySurfaces,
                harnessesDetected: [],
            },
            counts,
            findings: [],
            filesScanned: [],
            ...suppressionMeta,
        };
    }
    const critPenalty = counts.CRITICAL * SEVERITY_PENALTY.CRITICAL;
    const highPenalty = Math.min(54, counts.HIGH * SEVERITY_PENALTY.HIGH);
    const medPenalty = Math.min(28, counts.MEDIUM * SEVERITY_PENALTY.MEDIUM);
    const lowPenalty = Math.min(10, counts.LOW * SEVERITY_PENALTY.LOW);
    const score = Math.max(0, 100 - (critPenalty + highPenalty + medPenalty + lowPenalty));
    const grade = score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F";
    const verdict = counts.CRITICAL > 0 || counts.HIGH >= 3 || score < 55
        ? "DO_NOT_TRUST"
        : counts.HIGH > 0 || counts.MEDIUM > 0 || score < 85
            ? "REVIEW_RECOMMENDED"
            : "SAFE_TO_TRUST";
    return {
        target,
        scannedAt: new Date().toISOString(),
        engineVersion: VETAGENT_VERSION,
        score,
        grade,
        verdict,
        durationMs,
        inventory: {
            totalFilesScanned: filesScanned.length,
            bySurface,
            harnessesDetected: [...harnesses],
        },
        counts,
        findings: deduped,
        filesScanned,
        ...suppressionMeta,
    };
}
