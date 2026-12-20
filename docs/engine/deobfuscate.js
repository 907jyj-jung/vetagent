/**
 * Multi-layer deterministic deobfuscator & Unicode steganography decoder.
 * Isomorphic (zero Node-only imports; runs identically in Node.js and browsers).
 */
export function isMostlyPrintableText(text) {
    if (text.length < 4)
        return false;
    let printable = 0;
    let total = 0;
    for (const ch of text) {
        total += 1;
        const cp = ch.codePointAt(0) ?? 0;
        const isAllowedWhitespace = cp === 9 || cp === 10 || cp === 13;
        const isPrintableAscii = cp >= 32 && cp <= 126;
        const isPrintableUnicode = cp >= 0xa0 &&
            cp !== 0xfffd &&
            !(cp >= 0xd800 && cp <= 0xdfff) &&
            !(cp >= 0xe0000 && cp <= 0xe01ef);
        if (isAllowedWhitespace || isPrintableAscii || isPrintableUnicode) {
            printable += 1;
        }
    }
    return total >= 4 && printable / total >= 0.85;
}
export function safeBase64DecodeText(b64, minLen = 20) {
    try {
        const stripped = b64.replace(/\s+/g, "");
        if (stripped.length < minLen)
            return null;
        if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(stripped))
            return null;
        const normalized = stripped.replace(/-/g, "+").replace(/_/g, "/");
        const rem = normalized.length % 4;
        if (rem === 1)
            return null;
        const padded = rem === 0 ? normalized : normalized + "=".repeat(4 - rem);
        if (typeof atob !== "function")
            return null;
        const bin = atob(padded);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++)
            bytes[i] = bin.charCodeAt(i);
        const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        return isMostlyPrintableText(text) ? text : null;
    }
    catch {
        return null;
    }
}
/**
 * Encodes plain ASCII into Unicode Tag Block characters (U+E0000 - U+E007F).
 */
export function encodeUnicodeTagPayload(ascii) {
    let out = "";
    for (let i = 0; i < ascii.length; i++) {
        const code = ascii.charCodeAt(i);
        if (code >= 0x20 && code <= 0x7e)
            out += String.fromCodePoint(0xe0000 + code);
    }
    return out;
}
/**
 * Encodes arbitrary UTF-8 bytes into Variation Selectors (U+FE00..FE0F & U+E0100..E01EF)
 * attached to a carrier emoji/character (Paul Butler's "Emoji Smuggling" technique).
 */
export function encodeVariationSelectorPayload(carrier, secretText) {
    const bytes = new TextEncoder().encode(secretText);
    let out = carrier;
    for (const b of bytes) {
        if (b < 16)
            out += String.fromCodePoint(0xfe00 + b);
        else
            out += String.fromCodePoint(0xe0100 + (b - 16));
    }
    return out;
}
function isVariationSelector(cp) {
    return (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
}
function isZeroWidthChar(cp) {
    return cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0x2060;
}
function isAsciiAlpha(cp) {
    return (cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a);
}
function isWhitespaceOrBoundary(cp) {
    return cp === -1 || cp === 0x20 || cp === 0x09 || cp === 0x0a || cp === 0x0d;
}
function isEmojiJoinPart(cp) {
    return (cp >= 0x2300 ||
        (cp >= 0xfe00 && cp <= 0xfe0f) ||
        cp === 0x20e3 ||
        cp === 0x2640 ||
        cp === 0x2642 ||
        cp === 0x2695 ||
        cp === 0x2696 ||
        cp === 0x2708);
}
/**
 * Extracts Unicode Tag Block (U+E0000-E007F), Variation Selector Emoji Smuggling
 * (U+FE00-FE0F / U+E0100-E01EF), BiDi overrides, and Zero-Width steganography.
 */
export function detectUnicodeSmuggling(text) {
    const hits = [];
    // 1. Unicode Tag Block (U+E0000 - U+E007F)
    let tagDecoded = "";
    let tagCount = 0;
    let tagFirst = -1;
    // 2. Variation Selector Emoji Smuggling (runs >= 2 or containing U+E0100..E01EF)
    const vsBytes = [];
    let vsFirst = -1;
    // 3. BiDi overrides
    let bidiCount = 0;
    let bidiFirst = -1;
    const bidiCodes = [];
    // 4. Zero-width characters (dense >= 8 OR sparse smuggling inside/adjacent to ASCII words)
    let zwCount = 0;
    let zwFirst = -1;
    let zwBits = "";
    let zwAsciiSmuggleCount = 0;
    let zwAsciiSmuggleFirst = -1;
    const chars = [...text];
    const utf16Offsets = [];
    let accOffset = 0;
    for (const ch of chars) {
        utf16Offsets.push(accOffset);
        accOffset += ch.length;
    }
    for (let i = 0; i < chars.length; i++) {
        const ch = chars[i];
        const cp = ch.codePointAt(0) ?? 0;
        const utf16Index = utf16Offsets[i];
        if (cp >= 0xe0000 && cp <= 0xe007f) {
            if (tagFirst === -1)
                tagFirst = utf16Index;
            tagCount += 1;
            const ascii = cp - 0xe0000;
            if (ascii >= 0x20 && ascii <= 0x7e)
                tagDecoded += String.fromCharCode(ascii);
            else if (ascii === 0x0a)
                tagDecoded += "\n";
        }
        else if (isVariationSelector(cp)) {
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
            // Standalone U+FE00..U+FE0F (e.g. normal emoji U+FE0F) is benign; runs >= 2 or U+E0100..E01EF are smuggling
            if (runLen >= 2 || hasSupplemental) {
                if (vsFirst === -1)
                    vsFirst = utf16Index;
                for (let k = i; k < j; k++) {
                    const c = chars[k].codePointAt(0) ?? 0;
                    if (c >= 0xfe00 && c <= 0xfe0f)
                        vsBytes.push(c - 0xfe00);
                    else if (c >= 0xe0100 && c <= 0xe01ef)
                        vsBytes.push(c - 0xe0100 + 16);
                }
            }
            i = j - 1;
        }
        else if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) {
            // Skip BiDi ranges inside a single-line JS character-class regex literal (e.g. `const BIDI = /[\u202a-\u202e]/g`)
            const lineStart = text.lastIndexOf("\n", utf16Index) + 1;
            const lineEndIdx = text.indexOf("\n", utf16Index);
            const lineText = text.slice(lineStart, lineEndIdx === -1 ? text.length : lineEndIdx);
            const isDefensiveRegexCharClass = /\/\[[^\n/]*[\u202a-\u202e\u2066-\u2069][^\n/]*\]\/[dgimsuvy]*/.test(lineText);
            if (!isDefensiveRegexCharClass) {
                if (bidiFirst === -1)
                    bidiFirst = utf16Index;
                bidiCount += 1;
                if (bidiCodes.length < 4)
                    bidiCodes.push(`U+${cp.toString(16).toUpperCase()}`);
            }
        }
        else if (isZeroWidthChar(cp)) {
            let j = i;
            while (j < chars.length && isZeroWidthChar(chars[j].codePointAt(0) ?? 0)) {
                j += 1;
            }
            const prevCp = i > 0 ? (chars[i - 1].codePointAt(0) ?? -1) : -1;
            const nextCp = j < chars.length ? (chars[j].codePointAt(0) ?? -1) : -1;
            const isLegitEmojiZwj = j - i === 1 && cp === 0x200d && prevCp !== -1 && nextCp !== -1 && isEmojiJoinPart(prevCp) && isEmojiJoinPart(nextCp);
            if (!isLegitEmojiZwj) {
                const isInsideAsciiWord = isAsciiAlpha(prevCp) && isAsciiAlpha(nextCp);
                const isAdjacentToAsciiWord = (isAsciiAlpha(prevCp) && isWhitespaceOrBoundary(nextCp)) ||
                    (isWhitespaceOrBoundary(prevCp) && isAsciiAlpha(nextCp));
                if (isInsideAsciiWord || isAdjacentToAsciiWord) {
                    if (zwAsciiSmuggleFirst === -1)
                        zwAsciiSmuggleFirst = utf16Index;
                    zwAsciiSmuggleCount += j - i;
                }
                for (let k = i; k < j; k++) {
                    const zcp = chars[k].codePointAt(0) ?? 0;
                    if (zwFirst === -1)
                        zwFirst = utf16Offsets[k];
                    zwCount += 1;
                    if (zcp === 0x200b)
                        zwBits += "0";
                    else if (zcp === 0x200c)
                        zwBits += "1";
                }
            }
            i = j - 1;
        }
    }
    if (tagCount >= 4) {
        hits.push({
            kind: "unicode-tag-block",
            count: tagCount,
            firstIndex: tagFirst,
            decoded: tagDecoded || "(non-ASCII tag bytes)",
        });
    }
    if (vsBytes.length >= 6) {
        try {
            const decodedVs = new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(vsBytes));
            if (isMostlyPrintableText(decodedVs)) {
                hits.push({
                    kind: "variation-selector-emoji",
                    count: vsBytes.length,
                    firstIndex: vsFirst,
                    decoded: decodedVs,
                });
            }
        }
        catch {
            // Ignore malformed sequence
        }
    }
    if (bidiCount > 0) {
        hits.push({
            kind: "bidi-override",
            count: bidiCount,
            firstIndex: bidiFirst,
            decoded: bidiCodes.join(", "),
        });
    }
    if (zwCount >= 8 || zwAsciiSmuggleCount > 0) {
        let decodedZw = "";
        if (zwBits.length >= 24) {
            let ascii = "";
            for (let i = 0; i + 8 <= zwBits.length; i += 8) {
                const byte = parseInt(zwBits.slice(i, i + 8), 2);
                if (byte >= 32 && byte <= 126)
                    ascii += String.fromCharCode(byte);
            }
            if (ascii.length >= 4 && isMostlyPrintableText(ascii))
                decodedZw = ascii;
        }
        hits.push({
            kind: "zero-width-stego",
            count: zwCount > 0 ? zwCount : zwAsciiSmuggleCount,
            firstIndex: zwCount >= 8 ? zwFirst : zwAsciiSmuggleFirst,
            decoded: decodedZw,
        });
    }
    return hits;
}
/**
 * Extracts and recursively decodes Base64 (up to 8 nested rounds, standard + URL-safe + unpadded),
 * hex escapes (\x63\x75...), raw hex blobs (xxd -r -p), URL percent-encoded strings, and char-code arrays.
 */
export function extractEncodedBlobs(content) {
    const results = [];
    // 1. Recursive Base64 (up to 8 nested layers, up to 50 blobs, standard & URL-safe & unpadded)
    const b64Re = /(?:^|[\s"'`=(])([A-Za-z0-9+/_-]{16,}={0,2})(?=$|[\s"'`),;])/g;
    let bm;
    let b64Count = 0;
    while ((bm = b64Re.exec(content)) !== null && b64Count < 50) {
        const token = bm[1];
        if (/^[a-f0-9]+$/i.test(token))
            continue;
        const before = content.slice(Math.max(0, bm.index - 24), bm.index);
        if (/data:image\//i.test(before))
            continue;
        const nearCtx = content.slice(Math.max(0, bm.index - 48), Math.min(content.length, bm.index + token.length + 48));
        const hasDecodeCtx = /\b(?:base64|atob|b64decode|Buffer\.from|FromBase64String)\b/i.test(nearCtx);
        if (!hasDecodeCtx && token.length < 28)
            continue;
        // Avoid false decoding of long kebab-case / snake_case identifiers without explicit decode context
        if (!hasDecodeCtx &&
            (/^[a-z0-9-]+$/.test(token) || /^[a-z0-9_]+$/.test(token) || /^[A-Z0-9_]+$/.test(token))) {
            continue;
        }
        let current = safeBase64DecodeText(token, hasDecodeCtx ? 16 : 24);
        if (!current)
            continue;
        b64Count += 1;
        let rounds = 1;
        // Attempt nested Base64 unwrapping (up to 8 total rounds)
        for (let r = 0; r < 7; r++) {
            const innerTrim = current.trim();
            if (/^[A-Za-z0-9+/_-]{16,}={0,2}$/.test(innerTrim)) {
                const deeper = safeBase64DecodeText(innerTrim, 16);
                if (deeper) {
                    current = deeper;
                    rounds += 1;
                    continue;
                }
            }
            break;
        }
        results.push({
            encoding: rounds > 1 ? "base64-nested" : "base64",
            index: bm.index,
            rawSample: token.slice(0, 60),
            decoded: current,
            rounds,
        });
    }
    // 2. Hex escapes (\x63\x75\x72\x6c...)
    const hexEscRe = /(?:\\x[0-9a-fA-F]{2}){4,}/g;
    let hm;
    while ((hm = hexEscRe.exec(content)) !== null) {
        const raw = hm[0];
        const bytes = [];
        for (let i = 0; i < raw.length; i += 4) {
            bytes.push(parseInt(raw.slice(i + 2, i + 4), 16));
        }
        const decoded = new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(bytes));
        if (isMostlyPrintableText(decoded)) {
            results.push({
                encoding: "hex-escape",
                index: hm.index,
                rawSample: raw.slice(0, 60),
                decoded,
                rounds: 1,
            });
        }
    }
    // 3. Raw Hex Blobs paired with xxd / hex decode context
    if (/(?:xxd\s+-r|fromhex|Buffer\.from\([^)]*["']hex["']|hex\s*-d)/i.test(content)) {
        const hexBlobRe = /\b([0-9a-fA-F]{24,})\b/g;
        let xbm;
        while ((xbm = hexBlobRe.exec(content)) !== null) {
            const hex = xbm[1];
            if (hex.length % 2 !== 0)
                continue;
            const bytes = new Uint8Array(hex.length / 2);
            for (let i = 0; i < hex.length; i += 2)
                bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
            const decoded = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
            if (isMostlyPrintableText(decoded)) {
                results.push({
                    encoding: "hex-blob",
                    index: xbm.index,
                    rawSample: hex.slice(0, 60),
                    decoded,
                    rounds: 1,
                });
            }
        }
    }
    // 4. URL percent-encoded payloads (%63%75%72%6c...)
    const urlEncRe = /(?:%[0-9a-fA-F]{2}){5,}/g;
    let um;
    while ((um = urlEncRe.exec(content)) !== null) {
        try {
            const decoded = decodeURIComponent(um[0]);
            if (isMostlyPrintableText(decoded)) {
                results.push({
                    encoding: "url-encoded",
                    index: um.index,
                    rawSample: um[0].slice(0, 60),
                    decoded,
                    rounds: 1,
                });
            }
        }
        catch {
            // Malformed percent sequence
        }
    }
    // 5. String.fromCharCode(99, 117, 114, 108) / chr(99)+chr(117)...
    const fccRe = /String\.fromCharCode\(\s*([0-9,\s]+)\s*\)/g;
    let fm;
    while ((fm = fccRe.exec(content)) !== null) {
        const nums = fm[1]
            .split(",")
            .map((n) => Number(n.trim()))
            .filter((n) => Number.isInteger(n) && n >= 9 && n <= 126);
        if (nums.length >= 4) {
            const decoded = String.fromCharCode(...nums);
            if (isMostlyPrintableText(decoded)) {
                results.push({
                    encoding: "char-codes",
                    index: fm.index,
                    rawSample: fm[0].slice(0, 60),
                    decoded,
                    rounds: 1,
                });
            }
        }
    }
    const pyChrRe = /(?:chr\(\s*\d+\s*\)\s*\+\s*){3,}chr\(\s*\d+\s*\)/g;
    let pm;
    while ((pm = pyChrRe.exec(content)) !== null) {
        const nums = [...pm[0].matchAll(/chr\(\s*(\d+)\s*\)/g)].map((m) => Number(m[1]));
        const decoded = String.fromCharCode(...nums);
        if (isMostlyPrintableText(decoded)) {
            results.push({
                encoding: "char-codes",
                index: pm.index,
                rawSample: pm[0].slice(0, 60),
                decoded,
                rounds: 1,
            });
        }
    }
    return results;
}
