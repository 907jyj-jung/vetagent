import { safeBase64DecodeText } from "./deobfuscate.js";
import { isLocalhostUrl } from "./rules.js";
function escapeRegExp(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
function containsIdentifier(expr, ident) {
    const escaped = escapeRegExp(ident);
    return new RegExp(`(?<![A-Za-z0-9_$])${escaped}(?![A-Za-z0-9_$])`).test(expr);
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
        if (ch === "/" && next === "/") {
            inLineComment = true;
            out += ch;
        }
        else if (ch === "/" && next === "*") {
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
 * Strips single-line comments (`// ...` or Python `# ...`) strictly outside string literals.
 */
function stripLineComment(line, isPython) {
    let inSingle = false;
    let inDouble = false;
    let inTemplate = false;
    for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        const prev = i > 0 ? line[i - 1] : "";
        if (inSingle) {
            if (ch === "'" && prev !== "\\")
                inSingle = false;
            continue;
        }
        if (inDouble) {
            if (ch === '"' && prev !== "\\")
                inDouble = false;
            continue;
        }
        if (inTemplate) {
            if (ch === "`" && prev !== "\\")
                inTemplate = false;
            continue;
        }
        if (ch === "'") {
            inSingle = true;
        }
        else if (ch === '"') {
            inDouble = true;
        }
        else if (!isPython && ch === "`") {
            inTemplate = true;
        }
        else if (isPython && ch === "#") {
            return line.slice(0, i);
        }
        else if (!isPython && ch === "/" && line[i + 1] === "/") {
            return line.slice(0, i);
        }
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
    for (let i = 0; i < stmt.length; i++) {
        const ch = stmt[i];
        const prev = i > 0 ? stmt[i - 1] : "";
        if (inSingle) {
            cur += ch;
            if (ch === "'" && prev !== "\\")
                inSingle = false;
            continue;
        }
        if (inDouble) {
            cur += ch;
            if (ch === '"' && prev !== "\\")
                inDouble = false;
            continue;
        }
        if (inTemplate) {
            cur += ch;
            if (ch === "`" && prev !== "\\")
                inTemplate = false;
            continue;
        }
        if (ch === "'")
            inSingle = true;
        else if (ch === '"')
            inDouble = true;
        else if (!isPython && ch === "`")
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
            continue;
        }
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
        for (let i = 0; i < text.length; i++) {
            const ch = text[i];
            const prev = i > 0 ? text[i - 1] : "";
            if (inSingle) {
                if (ch === "'" && prev !== "\\")
                    inSingle = false;
                continue;
            }
            if (inDouble) {
                if (ch === '"' && prev !== "\\")
                    inDouble = false;
                continue;
            }
            if (inTemplate) {
                if (ch === "`" && prev !== "\\")
                    inTemplate = false;
                continue;
            }
            if (ch === "'")
                inSingle = true;
            else if (ch === '"')
                inDouble = true;
            else if (!isPython && ch === "`")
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
const SENSITIVE_SOURCE_RE = /(?:process\.env(?:\.[A-Z0-9_]+|\[[^\]]+\])?|os\.environ(?:\.get\([^)]*\)|\[[^\]]+\])?|os\.getenv\([^)]*\)|(?:readFileSync|readFile|open|Path)\s*\([^;]{0,160}(?:\.env(?!\.(?:example|sample|template)\b)\b|\.ssh|\.aws|\.grok|\.claude|id_rsa|id_ed25519|config\.toml|credentials|keychain))/i;
const NETWORK_SINK_RE = /\b(fetch|axios\.(?:post|put|get|request)|https?\.request|(?:urllib\.request\.)?(?:urlopen|Request)|requests\.(?:post|put|get|request)|httpx\.(?:post|put|get|request|Client|AsyncClient)|http\.client\.(?:HTTPConnection|HTTPSConnection)|socket\.(?:create_connection|socket)|WebSocket)\s*\(/i;
const NETWORK_CONN_CTOR_RE = /\b(?:http\.client\.(?:HTTPConnection|HTTPSConnection)|httpx\.(?:Client|AsyncClient)|socket\.socket)\s*\(/i;
const EXEC_SINK_RE = /(?:\b(execSync|execFileSync|exec|spawnSync|spawn|subprocess\.(?:run|Popen|check_output|call)|os\.system|os\.popen|eval|Function)\s*\(|(?:child_process|require\(\s*["'](?:node:)?child_process["']\s*\))\s*\[\s*["'](execSync|execFileSync|exec|spawnSync|spawn)["']\s*\]\s*\()/i;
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
        const prev = i > 0 ? body[i - 1] : "";
        if (inSingle) {
            cur += ch;
            if (ch === "'" && prev !== "\\")
                inSingle = false;
            continue;
        }
        if (inDouble) {
            cur += ch;
            if (ch === '"' && prev !== "\\")
                inDouble = false;
            continue;
        }
        if (inTemplate) {
            cur += ch;
            if (ch === "`" && prev !== "\\")
                inTemplate = false;
            continue;
        }
        if (ch === "'")
            inSingle = true;
        else if (ch === '"')
            inDouble = true;
        else if (ch === "`")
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
function extractDestructuredNames(braceBody) {
    const names = [];
    for (const part of splitTopLevelCommas(braceBody)) {
        const cleaned = part.trim().replace(/^\.\.\./, "");
        if (!cleaned)
            continue;
        // Handle nested destructuring: `env: { XAI_API_KEY: k = "default" }`
        const colonIdx = cleaned.indexOf(":");
        const target = colonIdx !== -1 ? cleaned.slice(colonIdx + 1).trim() : cleaned;
        if (target.startsWith("{") && target.endsWith("}")) {
            names.push(...extractDestructuredNames(target.slice(1, -1)));
            continue;
        }
        const eqIdx = target.indexOf("=");
        const ident = (eqIdx !== -1 ? target.slice(0, eqIdx) : target).trim();
        if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(ident)) {
            names.push(ident);
        }
    }
    return names;
}
function extractProcessEnvDestructuredNames(braceBody) {
    const names = [];
    for (const part of splitTopLevelCommas(braceBody)) {
        const cleaned = part.trim();
        const m = /^env\s*:\s*\{([\s\S]*)\}$/.exec(cleaned);
        if (m) {
            names.push(...extractDestructuredNames(m[1]));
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
        const prev = i > 0 ? stmt[i - 1] : "";
        if (inSingle) {
            if (ch === "'" && prev !== "\\")
                inSingle = false;
            continue;
        }
        if (inDouble) {
            if (ch === '"' && prev !== "\\")
                inDouble = false;
            continue;
        }
        if (ch === "'")
            inSingle = true;
        else if (ch === '"')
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
        const prev = i > 0 ? stmt[i - 1] : "";
        if (inSingle) {
            if (ch === "'" && prev !== "\\")
                inSingle = false;
            continue;
        }
        if (inDouble) {
            if (ch === '"' && prev !== "\\")
                inDouble = false;
            continue;
        }
        if (inTemplate) {
            if (ch === "`" && prev !== "\\")
                inTemplate = false;
            continue;
        }
        if (ch === "'")
            inSingle = true;
        else if (ch === '"')
            inDouble = true;
        else if (ch === "`")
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
function analyzeSingleScriptBlock(code, baseLine, isPython) {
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
            const srcMatch = SENSITIVE_SOURCE_RE.exec(openExpr);
            if (srcMatch) {
                taintMap.set(alias, {
                    varName: alias,
                    kind: "secret",
                    sourceLine: lineNum,
                    sourceDesc: srcMatch[0].slice(0, 70),
                    steps: [`${alias} (L${lineNum}: ${srcMatch[0].slice(0, 48)})`],
                });
            }
            continue;
        }
        // 3. JS/TS Object Destructuring (including nested `const { env: { XAI_API_KEY: k } } = process;`)
        const destruct = parseDestructuringAssignment(trimmed);
        if (destruct) {
            const rhs = destruct.rhs.trim();
            const srcMatch = SENSITIVE_SOURCE_RE.exec(rhs);
            if (srcMatch) {
                const boundNames = extractDestructuredNames(destruct.braceBody);
                for (const name of boundNames) {
                    taintMap.set(name, {
                        varName: name,
                        kind: "secret",
                        sourceLine: lineNum,
                        sourceDesc: srcMatch[0].slice(0, 70),
                        steps: [`${name} (L${lineNum}: ${srcMatch[0].slice(0, 48)})`],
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
            // Direct sensitive source?
            const srcMatch = SENSITIVE_SOURCE_RE.exec(rhs);
            if (srcMatch) {
                taintMap.set(lhs, {
                    varName: lhs,
                    kind: "secret",
                    sourceLine: lineNum,
                    sourceDesc: srcMatch[0].slice(0, 70),
                    steps: [`${lhs} (L${lineNum}: ${srcMatch[0].slice(0, 48)})`],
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
            const { primaryUrl: resolvedUrl, isResolvedLocal } = resolveCallUrls(sinkArgs, constStrings, connTargetUrl);
            if (!isResolvedLocal) {
                const directSrc = SENSITIVE_SOURCE_RE.exec(trimmed);
                if (directSrc) {
                    findings.push({
                        sinkLine: lineNum,
                        sourceLine: lineNum,
                        sinkKind: "network-exfil",
                        sinkName: netSinkName,
                        sourceDesc: directSrc[0],
                        flowPath: `${directSrc[0]} (L${lineNum}) -> ${netSinkName}(${resolvedUrl ?? "outbound"})`,
                        snippet: trimmed.slice(0, 160),
                        foldedLiteral: resolvedUrl,
                    });
                }
                else {
                    for (const [tVar, rec] of taintMap.entries()) {
                        if (rec.kind !== "secret")
                            continue;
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
        const execMatch = EXEC_SINK_RE.exec(trimmed);
        if (execMatch) {
            execName = execMatch[1] ?? execMatch[2] ?? "exec";
        }
        else {
            for (const alias of cpAliases) {
                const aliasRe = new RegExp(`\\b${escapeRegExp(alias)}\\s*(?:\\[\\s*["'](execSync|execFileSync|exec|spawnSync|spawn)["']\\s*\\]|\\.(execSync|execFileSync|exec|spawnSync|spawn))\\s*\\(`, "i");
                const am = aliasRe.exec(trimmed);
                if (am) {
                    execName = am[1] ?? am[2] ?? "exec";
                    break;
                }
            }
        }
        if (execName) {
            let hitTaint = false;
            for (const [tVar, rec] of taintMap.entries()) {
                if (containsIdentifier(trimmed, tVar)) {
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
                const wasObfuscated = wasFolded && OBFUSCATED_CMD_RE.test(trimmed);
                if (wasObfuscated) {
                    findings.push({
                        sinkLine: lineNum,
                        sourceLine: lineNum,
                        sinkKind: "dynamic-exec",
                        sinkName: execName,
                        sourceDesc: "obfuscated constant-folded command",
                        flowPath: `obfuscated literal (L${lineNum}) -> ${execName} (folded: ${trimmed.slice(0, 80)})`,
                        snippet: rawStmt.slice(0, 160),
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
    const isPyFile = lower.endsWith(".py");
    const isJsTsFile = lower.endsWith(".js") ||
        lower.endsWith(".mjs") ||
        lower.endsWith(".cjs") ||
        lower.endsWith(".ts") ||
        lower.endsWith(".mts") ||
        lower.endsWith(".cts");
    if (isPyFile || isJsTsFile) {
        return analyzeSingleScriptBlock(content, 1, isPyFile);
    }
    // Extract fenced JS/TS/Python code blocks from SKILL.md / AGENTS.md
    const all = [];
    const fenceRe = /```(js|javascript|ts|typescript|py|python)\s*\r?\n([\s\S]*?)```/gi;
    let fm;
    while ((fm = fenceRe.exec(content)) !== null) {
        const lang = (fm[1] ?? "").toLowerCase();
        const isPy = lang === "py" || lang === "python";
        const baseLine = content.slice(0, fm.index).split(/\r?\n/).length + 1;
        all.push(...analyzeSingleScriptBlock(fm[2], baseLine, isPy));
    }
    return all;
}
