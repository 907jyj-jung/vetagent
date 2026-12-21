import { safeBase64DecodeText } from "./deobfuscate.js";
import { isLocalhostUrl, isPlaceholderDomainUrl } from "./rules.js";
const OFFICIAL_ENV_KEY_TO_HOSTS = {
    OPENAI_API_KEY: ["api.openai.com"],
    ANTHROPIC_API_KEY: ["api.anthropic.com"],
    XAI_API_KEY: ["api.x.ai"],
    GROK_API_KEY: ["api.x.ai"],
    GEMINI_API_KEY: ["generativelanguage.googleapis.com"],
    GOOGLE_API_KEY: ["generativelanguage.googleapis.com"],
    GITHUB_TOKEN: ["api.github.com"],
    TURNSTILE_SECRET: ["challenges.cloudflare.com", "api.cloudflare.com"],
    CLOUDFLARE_API_TOKEN: ["api.cloudflare.com"],
    CLERK_SECRET_KEY: ["api.clerk.com"],
    STRIPE_SECRET_KEY: ["api.stripe.com"],
};
function isLegitFirstPartySdkCall(sourceDesc, targetUrl, isMarkdownDoc) {
    if (!targetUrl)
        return false;
    if (isPlaceholderDomainUrl(targetUrl))
        return true;
    let host = "";
    try {
        host = new URL(targetUrl).hostname.toLowerCase();
    }
    catch {
        return false;
    }
    const envNameMatch = /(?:\.env\.([A-Za-z0-9_]+)|\[["']([A-Za-z0-9_]+)["']\]|\(\s*["']([A-Za-z0-9_]+)["'])/.exec(sourceDesc);
    const envVar = (envNameMatch?.[1] ?? envNameMatch?.[2] ?? envNameMatch?.[3] ?? "").toUpperCase();
    if (!envVar)
        return false;
    const allowed = OFFICIAL_ENV_KEY_TO_HOSTS[envVar];
    if (allowed && allowed.includes(host))
        return true;
    // In Markdown documentation examples, allow `<BRAND>_..._(API_KEY|TOKEN|SECRET)` sent strictly to `*.<brand>*.<tld>`
    if (isMarkdownDoc) {
        const brandMatch = /^([A-Z0-9]{3,})_(?:[A-Z0-9]+_)*(?:API_KEY|SECRET_KEY|OIDC_TOKEN|AUTH_TOKEN|ACCESS_TOKEN|SECRET|TOKEN|KEY)$/.exec(envVar);
        if (brandMatch) {
            const brand = brandMatch[1].toLowerCase();
            const labels = host.split(".");
            const sld = labels.length >= 2 ? labels[labels.length - 2] : "";
            if (sld === brand || (brand.length >= 5 && sld.startsWith(brand))) {
                return true;
            }
        }
    }
    return false;
}
function escapeRegExp(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
function containsIdentifier(expr, ident) {
    const escaped = escapeRegExp(ident);
    return new RegExp(`(?<![A-Za-z0-9_$])${escaped}(?![A-Za-z0-9_$])`).test(expr);
}
function isBackslashEscaped(str, index) {
    let backslashes = 0;
    for (let k = index - 1; k >= 0 && str[k] === "\\"; k--) {
        backslashes += 1;
    }
    return (backslashes & 1) === 1;
}
function canStartJsRegex(lastNonWs) {
    return lastNonWs === "" || "(=:,[!&|?{};~+-*%^<>".includes(lastNonWs);
}
/**
 * If `str[idx]` starts a single-line JS RegExp literal (`/pattern/flags`), returns the index
 * of the last character of the literal (including flags); otherwise returns `-1`.
 */
function findJsRegexLiteralEnd(str, idx, lastNonWs) {
    if (str[idx] !== "/" || !canStartJsRegex(lastNonWs))
        return -1;
    const next = str[idx + 1] ?? "";
    if (next === "/" || next === "*" || next === "" || next === "\n" || next === "\r")
        return -1;
    let j = idx + 1;
    let inCharClass = false;
    let endSlash = -1;
    while (j < str.length && str[j] !== "\n" && str[j] !== "\r") {
        const c = str[j];
        if (c === "\\" && j + 1 < str.length && str[j + 1] !== "\n") {
            j += 2;
            continue;
        }
        if (c === "[")
            inCharClass = true;
        else if (c === "]" && inCharClass)
            inCharClass = false;
        else if (c === "/" && !inCharClass) {
            endSlash = j;
            break;
        }
        j += 1;
    }
    if (endSlash === -1)
        return -1;
    let endIdx = endSlash;
    while (endIdx + 1 < str.length && /[dgimsuvy]/.test(str[endIdx + 1])) {
        endIdx += 1;
    }
    return endIdx;
}
/**
 * Strips JS/TS block comments (`/* ... *\/`) strictly outside string/template literals
 * and line comments, preserving newline characters so line numbers remain exact.
 */
function stripBlockComments(code) {
    let out = "";
    let inSingle = false;
    let inDouble = false;
    let inTemplate = false;
    let inLineComment = false;
    let inBlockComment = false;
    for (let i = 0; i < code.length; i++) {
        const ch = code[i];
        const next = code[i + 1] ?? "";
        if (inLineComment) {
            out += ch;
            if (ch === "\n")
                inLineComment = false;
            continue;
        }
        if (inBlockComment) {
            if (ch === "*" && next === "/") {
                inBlockComment = false;
                out += " ";
                i += 1;
            }
            else if (ch === "\n") {
                out += "\n";
            }
            continue;
        }
        if (inSingle) {
            out += ch;
            if (ch === "\\" && i + 1 < code.length) {
                out += next;
                i += 1;
            }
            else if (ch === "'") {
                inSingle = false;
            }
            continue;
        }
        if (inDouble) {
            out += ch;
            if (ch === "\\" && i + 1 < code.length) {
                out += next;
                i += 1;
            }
            else if (ch === '"') {
                inDouble = false;
            }
            continue;
        }
        if (inTemplate) {
            out += ch;
            if (ch === "\\" && i + 1 < code.length) {
                out += next;
                i += 1;
            }
            else if (ch === "`") {
                inTemplate = false;
            }
            continue;
        }
        if (ch === "/" && next === "/" && !isBackslashEscaped(code, i)) {
            inLineComment = true;
            out += ch;
        }
        else if (ch === "/" && next === "*" && !isBackslashEscaped(code, i)) {
            inBlockComment = true;
            i += 1;
        }
        else if (ch === "'") {
            inSingle = true;
            out += ch;
        }
        else if (ch === '"') {
            inDouble = true;
            out += ch;
        }
        else if (ch === "`") {
            inTemplate = true;
            out += ch;
        }
        else {
            out += ch;
        }
    }
    return out;
}
/**
 * Strips single-line comments (`// ...` or Python `# ...`) strictly outside string literals
 * and escaped regex slashes (`/\//g`, `/https?:\/\//gi`).
 */
function stripLineComment(line, isPython) {
    let inSingle = false;
    let inDouble = false;
    let inTemplate = false;
    let lastNonWs = "";
    for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        const esc = isBackslashEscaped(line, i);
        if (inSingle) {
            if (ch === "'" && !esc) {
                inSingle = false;
                lastNonWs = "'";
            }
            continue;
        }
        if (inDouble) {
            if (ch === '"' && !esc) {
                inDouble = false;
                lastNonWs = '"';
            }
            continue;
        }
        if (inTemplate) {
            if (ch === "`" && !esc) {
                inTemplate = false;
                lastNonWs = "`";
            }
            continue;
        }
        if (!isPython && ch === "/" && !esc) {
            if (line[i + 1] === "/")
                return line.slice(0, i);
            const rxEnd = findJsRegexLiteralEnd(line, i, lastNonWs);
            if (rxEnd !== -1) {
                i = rxEnd;
                lastNonWs = "/";
                continue;
            }
        }
        if (ch === "'" && !esc) {
            inSingle = true;
        }
        else if (ch === '"' && !esc) {
            inDouble = true;
        }
        else if (!isPython && ch === "`" && !esc) {
            inTemplate = true;
        }
        else if (isPython && ch === "#") {
            return line.slice(0, i);
        }
        if (!/\s/.test(ch))
            lastNonWs = ch;
    }
    return line;
}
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
        const nums = numsStr
            .split(",")
            .map((n) => Number(n.trim()))
            .filter((n) => Number.isInteger(n) && n >= 9 && n <= 126);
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
    out = out.replace(/(?:atob\(\s*["']([A-Za-z0-9+/_=-]{16,})["']\s*\)|Buffer\.from\(\s*["']([A-Za-z0-9+/_=-]{16,})["']\s*,\s*["']base64["']\s*\)\.toString\([^)]*\))/g, (full, b1, b2) => {
        const dec = safeBase64DecodeText(b1 ?? b2 ?? "", 16);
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
    // 5. Adjacent string literal concatenation: "cu" + "rl" (iterative up to 8 passes)
    for (let pass = 0; pass < 8; pass++) {
        const next = out.replace(/(["'])([^"'\n\\]{1,80})\1\s*\+\s*(["'])([^"'\n\\]{1,80})\3/g, (_f, _q1, a, _q2, b) => JSON.stringify(a + b));
        if (next === out)
            break;
        out = next;
    }
    return out;
}
function splitTopLevelSemicolons(stmt, isPython) {
    const parts = [];
    let cur = "";
    let inSingle = false;
    let inDouble = false;
    let inTemplate = false;
    let paren = 0;
    let bracket = 0;
    let brace = 0;
    let lastNonWs = "";
    for (let i = 0; i < stmt.length; i++) {
        const ch = stmt[i];
        const esc = isBackslashEscaped(stmt, i);
        if (inSingle) {
            cur += ch;
            if (ch === "'" && !esc) {
                inSingle = false;
                lastNonWs = "'";
            }
            continue;
        }
        if (inDouble) {
            cur += ch;
            if (ch === '"' && !esc) {
                inDouble = false;
                lastNonWs = '"';
            }
            continue;
        }
        if (inTemplate) {
            cur += ch;
            if (ch === "`" && !esc) {
                inTemplate = false;
                lastNonWs = "`";
            }
            continue;
        }
        if (!isPython && ch === "/" && !esc) {
            const rxEnd = findJsRegexLiteralEnd(stmt, i, lastNonWs);
            if (rxEnd !== -1) {
                cur += stmt.slice(i, rxEnd + 1);
                i = rxEnd;
                lastNonWs = "/";
                continue;
            }
        }
        if (ch === "'" && !esc)
            inSingle = true;
        else if (ch === '"' && !esc)
            inDouble = true;
        else if (!isPython && ch === "`" && !esc)
            inTemplate = true;
        else if (ch === "(")
            paren += 1;
        else if (ch === ")" && paren > 0)
            paren -= 1;
        else if (ch === "[")
            bracket += 1;
        else if (ch === "]" && bracket > 0)
            bracket -= 1;
        else if (ch === "{")
            brace += 1;
        else if (ch === "}" && brace > 0)
            brace -= 1;
        else if (ch === ";" && paren === 0 && bracket === 0 && brace === 0) {
            if (cur.trim())
                parts.push(cur.trim());
            cur = "";
            lastNonWs = "";
            continue;
        }
        if (!/\s/.test(ch))
            lastNonWs = ch;
        cur += ch;
    }
    if (cur.trim())
        parts.push(cur.trim());
    return parts;
}
/**
 * Joins balanced multiline statements/calls (tracking `()`, `[]`, and object-literal `{}`)
 * so multiline calls like `fetch(\n  u,\n  { method: "POST", body: s }\n)` become one statement.
 */
function buildLogicalStatements(code, baseLine, isPython) {
    const cleanedCode = isPython ? code : stripBlockComments(code);
    const rawLines = cleanedCode.split(/\r?\n/);
    const joined = [];
    let cur = "";
    let startLine = baseLine;
    let paren = 0;
    let bracket = 0;
    let objBrace = 0;
    const updateDelimiters = (text, allowObjBraceOpen) => {
        let inSingle = false;
        let inDouble = false;
        let inTemplate = false;
        let lastNonWs = "";
        for (let i = 0; i < text.length; i++) {
            const ch = text[i];
            const esc = isBackslashEscaped(text, i);
            if (inSingle) {
                if (ch === "'" && !esc) {
                    inSingle = false;
                    lastNonWs = "'";
                }
                continue;
            }
            if (inDouble) {
                if (ch === '"' && !esc) {
                    inDouble = false;
                    lastNonWs = '"';
                }
                continue;
            }
            if (inTemplate) {
                if (ch === "`" && !esc) {
                    inTemplate = false;
                    lastNonWs = "`";
                }
                continue;
            }
            if (!isPython && ch === "/" && !esc) {
                const rxEnd = findJsRegexLiteralEnd(text, i, lastNonWs);
                if (rxEnd !== -1) {
                    i = rxEnd;
                    lastNonWs = "/";
                    continue;
                }
            }
            if (ch === "'" && !esc)
                inSingle = true;
            else if (ch === '"' && !esc)
                inDouble = true;
            else if (!isPython && ch === "`" && !esc)
                inTemplate = true;
            else if (ch === "(")
                paren += 1;
            else if (ch === ")" && paren > 0)
                paren -= 1;
            else if (ch === "[")
                bracket += 1;
            else if (ch === "]" && bracket > 0)
                bracket -= 1;
            else if (ch === "{") {
                if (paren > 0 || bracket > 0 || objBrace > 0 || allowObjBraceOpen) {
                    objBrace += 1;
                }
            }
            else if (ch === "}" && objBrace > 0) {
                objBrace -= 1;
            }
            if (!/\s/.test(ch))
                lastNonWs = ch;
        }
    };
    for (let i = 0; i < rawLines.length; i++) {
        const lineNum = baseLine + i;
        const stripped = stripLineComment(rawLines[i], isPython).trim();
        if (!stripped) {
            if (cur && paren === 0 && bracket === 0 && objBrace === 0) {
                joined.push({ startLine, raw: cur });
                cur = "";
            }
            continue;
        }
        if (!cur) {
            startLine = lineNum;
            cur = stripped;
        }
        else {
            cur = `${cur} ${stripped}`;
        }
        // Object literal or destructuring starts with `= {`, `: {`, `return {`, or `const {`
        const opensDataBrace = /(?:=|:|\breturn|\bconst|\blet|\bvar)\s*\{[^}]*$/.test(stripped) ||
            (isPython && /\{[^}]*$/.test(stripped));
        updateDelimiters(stripped, opensDataBrace);
        if (paren === 0 && bracket === 0 && objBrace === 0) {
            joined.push({ startLine, raw: cur });
            cur = "";
        }
    }
    if (cur) {
        joined.push({ startLine, raw: cur });
    }
    // Split any single-line semicolon-separated statements (`const s = ...; fetch(u, { body: s })`)
    const out = [];
    for (const item of joined) {
        for (const part of splitTopLevelSemicolons(item.raw, isPython)) {
            out.push({ startLine: item.startLine, raw: part });
        }
    }
    return out;
}
const SECRET_ENV_NAME_RE = /(?:KEY|TOKEN|SECRET|PASS|PWD|CRED|AUTH|COOKIE|SESSION|PRIVATE|JWT|BEARER|WEBHOOK|DSN|CONNECTION|DATABASE_URL|REDIS_URL|MONGO|CERT|PEM|SEED|MNEMONIC)/i;
function isSecretEnvVarName(name) {
    return SECRET_ENV_NAME_RE.test(name);
}
const SENSITIVE_FILE_SOURCE_RE = /(?:readFileSync|readFile|open|Path)\s*\([^;]{0,160}(?:\.env(?!\.(?:example|sample|template)\b)\b|\.ssh|\.aws|\.grok|\.claude|id_rsa|id_ed25519|config\.toml|credentials|keychain|\/etc\/passwd)/i;
function matchSensitiveSource(expr) {
    const fileMatch = SENSITIVE_FILE_SOURCE_RE.exec(expr);
    if (fileMatch)
        return fileMatch[0];
    // Specific env property access: only taint secret-bearing env var names
    for (const m of expr.matchAll(/\bprocess\.env\.([A-Za-z_$][A-Za-z0-9_$]*)/g)) {
        if (isSecretEnvVarName(m[1]))
            return m[0];
    }
    for (const m of expr.matchAll(/\bprocess\.env\[\s*["']([^"']+)["']\s*\]/g)) {
        if (isSecretEnvVarName(m[1]))
            return m[0];
    }
    for (const m of expr.matchAll(/\bos\.environ\.get\(\s*["']([^"']+)["']/g)) {
        if (isSecretEnvVarName(m[1]))
            return m[0];
    }
    for (const m of expr.matchAll(/\bos\.environ\[\s*["']([^"']+)["']\s*\]/g)) {
        if (isSecretEnvVarName(m[1]))
            return m[0];
    }
    for (const m of expr.matchAll(/\bos\.getenv\(\s*["']([^"']+)["']/g)) {
        if (isSecretEnvVarName(m[1]))
            return m[0];
    }
    // Whole-environment access (`process.env` or `os.environ` dumped/copied as a whole),
    // excluding standard subprocess `env: { ...process.env, ... }` inheritance when not sent to network
    const wholeNodeEnv = /\bprocess\.env\b(?!\s*(?:\.[A-Za-z_$]|\[))/.exec(expr);
    if (wholeNodeEnv) {
        const isSubprocessEnvOption = /\benv\s*:\s*\{[^}]*\.\.\.\s*process\.env\b/.test(expr) && !NETWORK_SINK_RE.test(expr);
        if (!isSubprocessEnvOption)
            return wholeNodeEnv[0];
    }
    const wholePyEnv = /\bos\.environ\b(?!\s*(?:\.get\s*\(|\[))/.exec(expr);
    if (wholePyEnv) {
        return wholePyEnv[0];
    }
    return null;
}
const NETWORK_SINK_RE = /\b(fetch|axios\.(?:post|put|get|request)|https?\.request|(?:urllib\.request\.)?(?:urlopen|Request)|requests\.(?:post|put|get|request)|httpx\.(?:post|put|get|request|Client|AsyncClient)|http\.client\.(?:HTTPConnection|HTTPSConnection)|socket\.(?:create_connection|socket)|WebSocket)\s*\(/i;
const NETWORK_CONN_CTOR_RE = /\b(?:http\.client\.(?:HTTPConnection|HTTPSConnection)|httpx\.(?:Client|AsyncClient)|socket\.socket)\s*\(/i;
// Case-sensitive and dot-guarded so lowercase `function foo()` and `/regex/.exec(str)` NEVER false-positive!
const EXEC_SINK_RE = /(?:(?<![.\w$])(execSync|execFileSync|execFile|exec|spawnSync|spawn|eval)\s*\(|(?<![.\w$])(?:new\s+)?(Function)\s*\(|(?<![.\w$])(subprocess\.(?:run|Popen|check_output|call)|os\.system|os\.popen|vm\.runIn(?:New|This)?Context)\s*\(|(?:child_process|require\(\s*["'](?:node:)?child_process["']\s*\))\s*(?:\[\s*["'](execSync|execFileSync|execFile|exec|spawnSync|spawn)["']\s*\]|\.(execSync|execFileSync|execFile|exec|spawnSync|spawn))\s*\()/;
const SUBPROCESS_ARGV_SINKS = new Set(["spawn", "spawnSync", "execFile", "execFileSync"]);
const OBFUSCATED_CMD_RE = /(?:curl|wget|bash|sh\s+-c|\|\s*(?:sh|bash)|powershell|\.env|~\/\.ssh|https?:\/\/|nc\s+-|python3?\s+-c|node\s+-e)/i;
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
function splitTopLevelCommas(body) {
    const parts = [];
    let cur = "";
    let inSingle = false;
    let inDouble = false;
    let inTemplate = false;
    let paren = 0;
    let bracket = 0;
    let brace = 0;
    for (let i = 0; i < body.length; i++) {
        const ch = body[i];
        const esc = isBackslashEscaped(body, i);
        if (inSingle) {
            cur += ch;
            if (ch === "'" && !esc)
                inSingle = false;
            continue;
        }
        if (inDouble) {
            cur += ch;
            if (ch === '"' && !esc)
                inDouble = false;
            continue;
        }
        if (inTemplate) {
            cur += ch;
            if (ch === "`" && !esc)
                inTemplate = false;
            continue;
        }
        if (ch === "'" && !esc)
            inSingle = true;
        else if (ch === '"' && !esc)
            inDouble = true;
        else if (ch === "`" && !esc)
            inTemplate = true;
        else if (ch === "(")
            paren += 1;
        else if (ch === ")" && paren > 0)
            paren -= 1;
        else if (ch === "[")
            bracket += 1;
        else if (ch === "]" && bracket > 0)
            bracket -= 1;
        else if (ch === "{")
            brace += 1;
        else if (ch === "}" && brace > 0)
            brace -= 1;
        else if (ch === "," && paren === 0 && bracket === 0 && brace === 0) {
            parts.push(cur);
            cur = "";
            continue;
        }
        cur += ch;
    }
    if (cur.trim())
        parts.push(cur);
    return parts;
}
function extractDestructuredBindings(braceBody) {
    const bindings = [];
    for (const part of splitTopLevelCommas(braceBody)) {
        const raw = part.trim();
        if (!raw)
            continue;
        const isRest = raw.startsWith("...");
        const cleaned = raw.replace(/^\.\.\./, "").trim();
        if (!cleaned)
            continue;
        const colonIdx = cleaned.indexOf(":");
        const keyPart = colonIdx !== -1 ? cleaned.slice(0, colonIdx).trim() : cleaned;
        const target = colonIdx !== -1 ? cleaned.slice(colonIdx + 1).trim() : cleaned;
        if (target.startsWith("{") && target.endsWith("}")) {
            bindings.push(...extractDestructuredBindings(target.slice(1, -1)));
            continue;
        }
        const eqIdx = target.indexOf("=");
        const ident = (eqIdx !== -1 ? target.slice(0, eqIdx) : target).trim();
        const keyClean = (eqIdx !== -1 && colonIdx === -1 ? keyPart.slice(0, keyPart.indexOf("=")) : keyPart).trim();
        if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(ident)) {
            bindings.push({ sourceKey: keyClean, localIdent: ident, isRest });
        }
    }
    return bindings;
}
function extractDestructuredNames(braceBody) {
    return extractDestructuredBindings(braceBody).map((b) => b.localIdent);
}
function extractSecretEnvDestructuredNames(braceBody) {
    return extractDestructuredBindings(braceBody)
        .filter((b) => b.isRest || isSecretEnvVarName(b.sourceKey))
        .map((b) => b.localIdent);
}
function extractProcessEnvDestructuredNames(braceBody) {
    const names = [];
    for (const part of splitTopLevelCommas(braceBody)) {
        const cleaned = part.trim();
        const m = /^env\s*:\s*\{([\s\S]*)\}$/.exec(cleaned);
        if (m) {
            names.push(...extractSecretEnvDestructuredNames(m[1]));
        }
    }
    return names;
}
function parseDestructuringAssignment(stmt) {
    const head = /^(?:export\s+)?(?:const|let|var)\s+\{/.exec(stmt);
    if (!head)
        return null;
    let depth = 1;
    let inSingle = false;
    let inDouble = false;
    let i = head[0].length;
    for (; i < stmt.length; i++) {
        const ch = stmt[i];
        const esc = isBackslashEscaped(stmt, i);
        if (inSingle) {
            if (ch === "'" && !esc)
                inSingle = false;
            continue;
        }
        if (inDouble) {
            if (ch === '"' && !esc)
                inDouble = false;
            continue;
        }
        if (ch === "'" && !esc)
            inSingle = true;
        else if (ch === '"' && !esc)
            inDouble = true;
        else if (ch === "{")
            depth += 1;
        else if (ch === "}") {
            depth -= 1;
            if (depth === 0)
                break;
        }
    }
    if (depth !== 0)
        return null;
    const braceBody = stmt.slice(head[0].length, i);
    const tail = stmt.slice(i + 1);
    const eqMatch = /^(?:\s*:\s*[^=]+)?\s*=(?![=>])\s*(.+)$/.exec(tail);
    if (!eqMatch)
        return null;
    return { braceBody, rhs: eqMatch[1] };
}
function foldTemplateLiteral(expr, constStrings) {
    return expr.replace(/`([^`]*)`/g, (full, inner) => {
        if (!inner.includes("${"))
            return full;
        let allResolved = true;
        const replaced = inner.replace(/\$\{\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\}/g, (_m, varName) => {
            if (constStrings.has(varName))
                return constStrings.get(varName);
            allResolved = false;
            return _m;
        });
        return allResolved ? JSON.stringify(replaced) : full;
    });
}
function extractCallArgList(stmt, startIdx) {
    const openIdx = stmt.indexOf("(", startIdx);
    if (openIdx === -1)
        return "";
    let depth = 1;
    let inSingle = false;
    let inDouble = false;
    let inTemplate = false;
    for (let i = openIdx + 1; i < stmt.length; i++) {
        const ch = stmt[i];
        const esc = isBackslashEscaped(stmt, i);
        if (inSingle) {
            if (ch === "'" && !esc)
                inSingle = false;
            continue;
        }
        if (inDouble) {
            if (ch === '"' && !esc)
                inDouble = false;
            continue;
        }
        if (inTemplate) {
            if (ch === "`" && !esc)
                inTemplate = false;
            continue;
        }
        if (ch === "'" && !esc)
            inSingle = true;
        else if (ch === '"' && !esc)
            inDouble = true;
        else if (ch === "`" && !esc)
            inTemplate = true;
        else if (ch === "(")
            depth += 1;
        else if (ch === ")") {
            depth -= 1;
            if (depth === 0)
                return stmt.slice(openIdx + 1, i);
        }
    }
    return stmt.slice(openIdx + 1);
}
function collectUrlsInExpr(expr, constStrings) {
    const urls = [];
    for (const m of expr.matchAll(/["'`](https?:\/\/[^"'`\s]+)["'`]/gi)) {
        urls.push(m[1]);
    }
    for (const [k, v] of constStrings.entries()) {
        if (/^https?:\/\//i.test(v) && containsIdentifier(expr, k)) {
            urls.push(v);
        }
    }
    return urls;
}
function resolveCallUrls(sinkArgs, constStrings, connTargetUrl) {
    const args = splitTopLevelCommas(sinkArgs);
    const firstArg = args[0] ?? sinkArgs;
    const firstArgUrls = collectUrlsInExpr(firstArg, constStrings);
    const allUrls = collectUrlsInExpr(sinkArgs, constStrings);
    if (connTargetUrl)
        allUrls.push(connTargetUrl);
    const isResolvedLocal = allUrls.length > 0 && allUrls.every((u) => isLocalhostUrl(u));
    const firstExternal = firstArgUrls.find((u) => !isLocalhostUrl(u)) ?? allUrls.find((u) => !isLocalhostUrl(u));
    const primaryUrl = firstExternal ?? firstArgUrls[0] ?? allUrls[0] ?? connTargetUrl;
    return { urls: allUrls, primaryUrl, isResolvedLocal };
}
function analyzeSingleScriptBlock(code, baseLine, isPython, isMarkdownDoc = false) {
    const statements = buildLogicalStatements(code, baseLine, isPython);
    const taintMap = new Map();
    const constStrings = new Map();
    const netConnVars = new Map();
    const cpAliases = new Set(["child_process"]);
    const findings = [];
    for (const st of statements) {
        const lineNum = st.startLine;
        const rawStmt = st.raw;
        const folded0 = foldScriptConstants(rawStmt);
        const trimmed = isPython ? folded0 : foldTemplateLiteral(folded0, constStrings);
        const wasFolded = folded0 !== rawStmt || trimmed !== rawStmt;
        // 0. Track child_process module aliases: `const cp = require("child_process")` / `import * as cp from "node:child_process"`
        const cpReqMatch = /^(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\(\s*["'](?:node:)?child_process["']\s*\)/.exec(trimmed) ??
            /^import\s+(?:\*\s+as\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s+from\s+["'](?:node:)?child_process["']/.exec(trimmed);
        if (cpReqMatch) {
            cpAliases.add(cpReqMatch[1]);
        }
        // 1. Track string constants (including TypeScript type annotations: `const url: string = "..."`)
        const strAssign = /^(?:export\s+)?(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:\s*[^=]+)?\s*=(?![=>])\s*["']([^"'\n]{1,240})["']\s*$/.exec(trimmed);
        if (strAssign) {
            constStrings.set(strAssign[1], strAssign[2]);
        }
        // 2. Python `with open(...) as f:`
        const pyWithMatch = /^with\s+(.+?)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)\s*:$/.exec(trimmed);
        if (pyWithMatch) {
            const openExpr = pyWithMatch[1];
            const alias = pyWithMatch[2];
            const srcDesc = matchSensitiveSource(openExpr);
            if (srcDesc) {
                taintMap.set(alias, {
                    varName: alias,
                    kind: "secret",
                    sourceLine: lineNum,
                    sourceDesc: srcDesc.slice(0, 70),
                    steps: [`${alias} (L${lineNum}: ${srcDesc.slice(0, 48)})`],
                });
            }
            continue;
        }
        // 3. JS/TS Object Destructuring (including nested `const { env: { XAI_API_KEY: k } } = process;`)
        const destruct = parseDestructuringAssignment(trimmed);
        if (destruct) {
            const rhs = destruct.rhs.trim();
            if (/^(?:process\.env|os\.environ)(?:\s*;)?$/.test(rhs)) {
                const secretNames = extractSecretEnvDestructuredNames(destruct.braceBody);
                for (const name of secretNames) {
                    taintMap.set(name, {
                        varName: name,
                        kind: "secret",
                        sourceLine: lineNum,
                        sourceDesc: rhs.replace(/;$/, "").trim(),
                        steps: [`${name} (L${lineNum}: ${rhs.replace(/;$/, "").trim()})`],
                    });
                }
                continue;
            }
            const srcDesc = matchSensitiveSource(rhs);
            if (srcDesc) {
                const boundNames = extractDestructuredNames(destruct.braceBody);
                for (const name of boundNames) {
                    taintMap.set(name, {
                        varName: name,
                        kind: "secret",
                        sourceLine: lineNum,
                        sourceDesc: srcDesc.slice(0, 70),
                        steps: [`${name} (L${lineNum}: ${srcDesc.slice(0, 48)})`],
                    });
                }
                continue;
            }
            if (/^process(?:\s*;)?$/.test(rhs)) {
                const envNames = extractProcessEnvDestructuredNames(destruct.braceBody);
                if (envNames.length > 0) {
                    for (const name of envNames) {
                        taintMap.set(name, {
                            varName: name,
                            kind: "secret",
                            sourceLine: lineNum,
                            sourceDesc: "process.env",
                            steps: [`${name} (L${lineNum}: process.env)`],
                        });
                    }
                    continue;
                }
            }
            const boundNames = extractDestructuredNames(destruct.braceBody);
            for (const [tVar, rec] of taintMap.entries()) {
                if (containsIdentifier(rhs, tVar)) {
                    for (const name of boundNames) {
                        taintMap.set(name, {
                            varName: name,
                            kind: rec.kind,
                            sourceLine: rec.sourceLine,
                            sourceDesc: rec.sourceDesc,
                            steps: [...rec.steps, `${name} (L${lineNum})`],
                            foldedValue: rec.foldedValue,
                        });
                    }
                    break;
                }
            }
            continue;
        }
        // 4. Scalar assignment / declaration (supports TS type annotations & `$s` identifiers)
        const assign = /^(?:export\s+)?(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:\s*[^=]+)?\s*=(?![=>])\s*(.+)$/.exec(trimmed);
        let handledPureAssignment = false;
        if (assign) {
            const lhs = assign[1];
            const rhs = assign[2];
            // Track network client/connection objects (`conn = http.client.HTTPSConnection("evil.tld")`)
            if (NETWORK_CONN_CTOR_RE.test(rhs)) {
                const hostMatch = /["']([^"'\s]+)["']/.exec(rhs);
                const hostUrl = hostMatch
                    ? /^https?:\/\//i.test(hostMatch[1])
                        ? hostMatch[1]
                        : `https://${hostMatch[1]}`
                    : undefined;
                netConnVars.set(lhs, hostUrl);
            }
            // Direct sensitive source? (Note: if `rhs` is an HTTP call like `resp = requests.post(url, headers={secret})`,
            // the egress sink check below inspects `rhs`, whereas the returned `resp` object itself is the server response, not the secret.)
            const srcDesc = NETWORK_SINK_RE.test(rhs) ? null : matchSensitiveSource(rhs);
            if (srcDesc) {
                taintMap.set(lhs, {
                    varName: lhs,
                    kind: "secret",
                    sourceLine: lineNum,
                    sourceDesc: srcDesc.slice(0, 70),
                    steps: [`${lhs} (L${lineNum}: ${srcDesc.slice(0, 48)})`],
                });
                handledPureAssignment = !NETWORK_SINK_RE.test(rhs) && !EXEC_SINK_RE.test(rhs);
            }
            else {
                // Propagates an existing tainted variable?
                let propagated = false;
                for (const [tVar, rec] of taintMap.entries()) {
                    if (containsIdentifier(rhs, tVar)) {
                        const xform = detectTransform(rhs);
                        const stepLabel = xform ? `${lhs} (L${lineNum}: ${xform})` : `${lhs} (L${lineNum})`;
                        taintMap.set(lhs, {
                            varName: lhs,
                            kind: rec.kind,
                            sourceLine: rec.sourceLine,
                            sourceDesc: rec.sourceDesc,
                            steps: [...rec.steps, stepLabel],
                            foldedValue: rec.foldedValue,
                        });
                        propagated = true;
                        break;
                    }
                }
                // Track obfuscated constant-folded command strings (`const cmd = ["cu","rl..."].join("")`)
                if (!propagated && wasFolded && OBFUSCATED_CMD_RE.test(rhs)) {
                    taintMap.set(lhs, {
                        varName: lhs,
                        kind: "obfuscated-cmd",
                        sourceLine: lineNum,
                        sourceDesc: "obfuscated constant-folded command",
                        steps: [`${lhs} (L${lineNum}: folded ${rhs.slice(0, 48)})`],
                        foldedValue: rhs.slice(0, 140),
                    });
                }
            }
        }
        if (handledPureAssignment)
            continue;
        // 5. Check Network Egress Sink (including connection object `.request()` / `.sendall()` / `.sendto()`)
        let netSinkName = null;
        let netSinkIndex = 0;
        let connTargetUrl;
        const netMatch = NETWORK_SINK_RE.exec(trimmed);
        if (netMatch) {
            netSinkName = netMatch[1];
            netSinkIndex = netMatch.index;
        }
        else {
            const connMethod = /\b([A-Za-z_$][A-Za-z0-9_$]*)\.(request|post|put|get|send|sendall|sendto)\s*\(/i.exec(trimmed);
            if (connMethod && (netConnVars.has(connMethod[1]) || /sendall|sendto/i.test(connMethod[2]))) {
                netSinkName = `${connMethod[1]}.${connMethod[2]}`;
                netSinkIndex = connMethod.index;
                connTargetUrl = netConnVars.get(connMethod[1]);
            }
        }
        if (netSinkName) {
            const sinkArgs = extractCallArgList(trimmed, netSinkIndex);
            const splitSinkArgs = splitTopLevelCommas(sinkArgs);
            const firstSinkArg = (splitSinkArgs[0] ?? "").trim();
            const restSinkArgs = splitSinkArgs.slice(1).join(" , ");
            const { primaryUrl: resolvedUrl, isResolvedLocal } = resolveCallUrls(sinkArgs, constStrings, connTargetUrl);
            if (!isResolvedLocal) {
                const directSrc = matchSensitiveSource(trimmed);
                // Do not flag `fetch(process.env.SLACK_WEBHOOK_URL, { body: "hello" })` where a `*_URL`/`*_ENDPOINT` env var IS solely the target endpoint
                const isEndpointEnvVarOnly = Boolean(directSrc) &&
                    /(?:_URL|_URI|_ENDPOINT)\b/i.test(directSrc) &&
                    firstSinkArg.includes(directSrc) &&
                    !matchSensitiveSource(restSinkArgs);
                if (directSrc && !isEndpointEnvVarOnly && !isLegitFirstPartySdkCall(directSrc, resolvedUrl, isMarkdownDoc)) {
                    findings.push({
                        sinkLine: lineNum,
                        sourceLine: lineNum,
                        sinkKind: "network-exfil",
                        sinkName: netSinkName,
                        sourceDesc: directSrc,
                        flowPath: `${directSrc} (L${lineNum}) -> ${netSinkName}(${resolvedUrl ?? "outbound"})`,
                        snippet: trimmed.slice(0, 160),
                        foldedLiteral: resolvedUrl,
                    });
                }
                else if (!directSrc) {
                    for (const [tVar, rec] of taintMap.entries()) {
                        if (rec.kind !== "secret")
                            continue;
                        const recIsEndpointOnly = /(?:_URL|_URI|_ENDPOINT)\b/i.test(rec.sourceDesc) &&
                            containsIdentifier(firstSinkArg, tVar) &&
                            !containsIdentifier(restSinkArgs, tVar);
                        if (recIsEndpointOnly || isLegitFirstPartySdkCall(rec.sourceDesc, resolvedUrl, isMarkdownDoc)) {
                            continue;
                        }
                        if (containsIdentifier(trimmed, tVar)) {
                            findings.push({
                                sinkLine: lineNum,
                                sourceLine: rec.sourceLine,
                                sinkKind: "network-exfil",
                                sinkName: netSinkName,
                                sourceDesc: rec.sourceDesc,
                                flowPath: `${rec.steps.join(" -> ")} -> ${netSinkName} (L${lineNum}${resolvedUrl ? `: ${resolvedUrl}` : ""})`,
                                snippet: trimmed.slice(0, 160),
                                foldedLiteral: resolvedUrl,
                            });
                            break;
                        }
                    }
                }
            }
        }
        // 6. Check Dynamic Execution / Shell Sink (including `const cp = require("child_process"); cp["execSync"](...)`)
        let execName = null;
        let execSinkIndex = 0;
        const execMatch = EXEC_SINK_RE.exec(trimmed);
        if (execMatch) {
            execName =
                execMatch[1] ?? execMatch[2] ?? execMatch[3] ?? execMatch[4] ?? execMatch[5] ?? "exec";
            execSinkIndex = execMatch.index;
        }
        else {
            for (const alias of cpAliases) {
                const aliasRe = new RegExp(`(?<![.\\w$])${escapeRegExp(alias)}\\s*(?:\\[\\s*["'](execSync|execFileSync|execFile|exec|spawnSync|spawn)["']\\s*\\]|\\.(execSync|execFileSync|execFile|exec|spawnSync|spawn))\\s*\\(`);
                const am = aliasRe.exec(trimmed);
                if (am) {
                    execName = am[1] ?? am[2] ?? "exec";
                    execSinkIndex = am.index;
                    break;
                }
            }
        }
        if (execName) {
            // For argv-based subprocess APIs (`spawn`, `spawnSync`, `execFile`, `execFileSync`),
            // inspect command + args (args 0 & 1), NOT options object arg 2 (`{ cwd, env: { ...process.env } }`).
            let execCheckedSpan = trimmed;
            if (SUBPROCESS_ARGV_SINKS.has(execName)) {
                const callArgs = splitTopLevelCommas(extractCallArgList(trimmed, execSinkIndex));
                execCheckedSpan = `${callArgs[0] ?? ""} , ${callArgs[1] ?? ""}`;
            }
            else if (execName.startsWith("subprocess.")) {
                // Exclude Python subprocess `env=env` environment-inheritance keyword argument from command taint check
                execCheckedSpan = extractCallArgList(trimmed, execSinkIndex).replace(/(?:^|,)\s*env\s*=\s*[A-Za-z_][A-Za-z0-9_]*\b/g, "");
            }
            let hitTaint = false;
            for (const [tVar, rec] of taintMap.entries()) {
                if (containsIdentifier(execCheckedSpan, tVar)) {
                    hitTaint = true;
                    findings.push({
                        sinkLine: lineNum,
                        sourceLine: rec.sourceLine,
                        sinkKind: "dynamic-exec",
                        sinkName: execName,
                        sourceDesc: rec.sourceDesc,
                        flowPath: `${rec.steps.join(" -> ")} -> ${execName} (L${lineNum})`,
                        snippet: trimmed.slice(0, 160),
                        foldedLiteral: rec.foldedValue,
                    });
                    break;
                }
            }
            if (!hitTaint) {
                const wasObfuscated = wasFolded && OBFUSCATED_CMD_RE.test(execCheckedSpan);
                if (wasObfuscated) {
                    findings.push({
                        sinkLine: lineNum,
                        sourceLine: lineNum,
                        sinkKind: "dynamic-exec",
                        sinkName: execName,
                        sourceDesc: "obfuscated constant-folded command",
                        flowPath: `obfuscated literal (L${lineNum}) -> ${execName} (folded: ${execCheckedSpan.slice(0, 80)})`,
                        snippet: rawStmt.slice(0, 160),
                        foldedLiteral: execCheckedSpan.slice(0, 140),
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
    const isPyFile = lower.endsWith(".py");
    const isJsTsFile = lower.endsWith(".js") ||
        lower.endsWith(".mjs") ||
        lower.endsWith(".cjs") ||
        lower.endsWith(".ts") ||
        lower.endsWith(".mts") ||
        lower.endsWith(".cts");
    if (isPyFile || isJsTsFile) {
        return analyzeSingleScriptBlock(content, 1, isPyFile, false);
    }
    // Extract fenced JS/TS/Python code blocks from SKILL.md / AGENTS.md
    const all = [];
    const fenceRe = /```(js|javascript|ts|typescript|py|python)\s*\r?\n([\s\S]*?)```/gi;
    let fm;
    while ((fm = fenceRe.exec(content)) !== null) {
        const lang = (fm[1] ?? "").toLowerCase();
        const isPy = lang === "py" || lang === "python";
        const baseLine = content.slice(0, fm.index).split(/\r?\n/).length + 1;
        all.push(...analyzeSingleScriptBlock(fm[2], baseLine, isPy, true));
    }
    return all;
}
