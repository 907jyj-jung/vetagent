import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join, relative, resolve } from "node:path";
import { classifyAgentSurface, inferSurfaceByExtension, isAgentSurfacePath } from "./rules.js";
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "dist-test", "target", ".next", "build", "coverage"]);
export function collectLocalAgentFiles(rootDir, maxFiles = 120) {
    const absRoot = resolve(rootDir);
    const files = [];
    const walk = (dir, depth) => {
        if (depth > 7 || files.length >= maxFiles)
            return;
        let entries;
        try {
            entries = readdirSync(dir, { withFileTypes: true });
        }
        catch {
            return;
        }
        for (const entry of entries) {
            if (files.length >= maxFiles)
                break;
            const full = join(dir, entry.name);
            if (entry.isDirectory()) {
                if (SKIP_DIRS.has(entry.name))
                    continue;
                walk(full, depth + 1);
            }
            else if (entry.isFile()) {
                const rel = relative(absRoot, full).replace(/\\/g, "/");
                if (!isAgentSurfacePath(rel))
                    continue;
                try {
                    const st = statSync(full);
                    if (st.size > 300_000)
                        continue;
                    const content = readFileSync(full, "utf8");
                    files.push({ path: rel, content });
                }
                catch {
                    // Skip unreadable files
                }
            }
        }
    };
    const rootStat = statSync(absRoot);
    if (rootStat.isFile()) {
        const content = readFileSync(absRoot, "utf8");
        const displayPath = basename(absRoot);
        const normFull = absRoot.replace(/\\/g, "/");
        const surface = classifyAgentSurface(normFull) ?? inferSurfaceByExtension(displayPath) ?? undefined;
        return [{ path: displayPath, content, surface }];
    }
    walk(absRoot, 0);
    return files;
}
