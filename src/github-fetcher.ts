import { isAgentSurfacePath } from "./rules.js";
import type { VirtualFile } from "./types.js";

export interface ParsedGitHubTarget {
  owner: string;
  repo: string;
  ref?: string;
}

export function parseGitHubTarget(input: string): ParsedGitHubTarget | null {
  const trimmed = input.trim().replace(/\/+$/, "").replace(/\.git$/, "");
  // Support branch names containing `/` (e.g. https://github.com/org/repo/tree/feature/foo)
  const urlMatch = /^https?:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:\/tree\/([^?#]+))?/i.exec(trimmed);
  if (urlMatch) {
    return { owner: urlMatch[1]!, repo: urlMatch[2]!, ref: urlMatch[3] };
  }
  const shortMatch = /^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:@([A-Za-z0-9_./-]+))?$/.exec(trimmed);
  if (shortMatch) {
    return { owner: shortMatch[1]!, repo: shortMatch[2]!, ref: shortMatch[3] };
  }
  return null;
}

function encodePathSegments(path: string): string {
  return path
    .split("/")
    .map((seg) => encodeURIComponent(seg))
    .join("/");
}

export interface GitHubFetchResult {
  target: string;
  defaultBranch: string;
  totalTreeEntries: number;
  matchedPaths: string[];
  files: VirtualFile[];
  truncated: boolean;
  failedFetches: string[];
}

/**
 * Fetches all AI-agent surface files (SKILL.md, AGENTS.md, hooks, plugins, MCP configs)
 * from any public or private GitHub repository.
 * Uses GitHub Contents API (`application/vnd.github.raw+json`) when a token is provided
 * (enabling private repos), or `raw.githubusercontent.com` for unauthenticated public repos.
 * Works identically in Node.js and in browsers (CORS-enabled).
 */
export async function fetchGitHubAgentFiles(
  repoInput: string,
  options?: { token?: string; maxFiles?: number },
): Promise<GitHubFetchResult> {
  const parsed = parseGitHubTarget(repoInput);
  if (!parsed) {
    throw new Error(
      `Invalid GitHub repository reference: "${repoInput}". Expected "owner/repo" or https://github.com/owner/repo.`,
    );
  }

  const maxFiles = options?.maxFiles ?? 40;
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
  };
  if (options?.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }

  let ref = parsed.ref;
  let treeData: { tree?: Array<{ path: string; type: string; size?: number }>; sha?: string; truncated?: boolean } | null =
    null;

  // Try direct HEAD or ref tree first (preserving `/` inside branch names)
  const tryRef = ref ?? "HEAD";
  const treeRes = await fetch(
    `https://api.github.com/repos/${parsed.owner}/${parsed.repo}/git/trees/${encodePathSegments(tryRef)}?recursive=1`,
    { headers, signal: AbortSignal.timeout(20_000) },
  );

  if (treeRes.ok) {
    treeData = (await treeRes.json()) as {
      tree?: Array<{ path: string; type: string; size?: number }>;
      sha?: string;
      truncated?: boolean;
    };
    if (!ref) {
      ref = treeData.sha ?? "main";
    }
  } else {
    if (treeRes.status === 403) {
      throw new Error(
        "GitHub API rate limit exceeded. Pass a GitHub token (--token or UI token field) for 5,000 req/hr.",
      );
    }
    if (treeRes.status === 404) {
      throw new Error(`Repository "${parsed.owner}/${parsed.repo}" not found or private.`);
    }
    // Fallback: query repo default_branch
    const metaRes = await fetch(`https://api.github.com/repos/${parsed.owner}/${parsed.repo}`, {
      headers,
      signal: AbortSignal.timeout(15_000),
    });
    if (!metaRes.ok) {
      throw new Error(`GitHub API error (${metaRes.status}) fetching ${parsed.owner}/${parsed.repo}.`);
    }
    const meta = (await metaRes.json()) as { default_branch?: string };
    ref = meta.default_branch ?? "main";
    const retryRes = await fetch(
      `https://api.github.com/repos/${parsed.owner}/${parsed.repo}/git/trees/${encodePathSegments(ref)}?recursive=1`,
      { headers, signal: AbortSignal.timeout(20_000) },
    );
    if (!retryRes.ok) {
      throw new Error(`Failed to fetch repository file tree (${retryRes.status}).`);
    }
    treeData = (await retryRes.json()) as {
      tree?: Array<{ path: string; type: string; size?: number }>;
      truncated?: boolean;
    };
  }

  const entries = treeData.tree ?? [];
  const allMatched = entries
    .filter((e) => e.type === "blob" && (e.size ?? 0) <= 250_000 && isAgentSurfacePath(e.path))
    .map((e) => e.path);
  const truncated = Boolean(treeData.truncated) || allMatched.length > maxFiles;
  const matched = allMatched.slice(0, maxFiles);

  const files: VirtualFile[] = [];
  const failedFetches: string[] = [];
  const concurrency = 8;

  for (let i = 0; i < matched.length; i += concurrency) {
    const batch = matched.slice(i, i + concurrency);
    const results = await Promise.all(
      batch.map(async (path) => {
        const encodedPath = encodePathSegments(path);
        try {
          let r: Response;
          if (options?.token) {
            // Use authenticated GitHub Contents API so private repositories work cleanly
            const apiUrl = `https://api.github.com/repos/${parsed.owner}/${parsed.repo}/contents/${encodedPath}?ref=${encodeURIComponent(ref!)}`;
            r = await fetch(apiUrl, {
              headers: {
                Accept: "application/vnd.github.raw+json",
                Authorization: `Bearer ${options.token}`,
              },
              signal: AbortSignal.timeout(12_000),
            });
          } else {
            const rawUrl = `https://raw.githubusercontent.com/${parsed.owner}/${parsed.repo}/${encodePathSegments(ref!)}/${encodedPath}`;
            r = await fetch(rawUrl, { signal: AbortSignal.timeout(12_000) });
          }
          if (!r.ok) return { path, content: null as string | null };
          const content = await r.text();
          return { path, content };
        } catch {
          return { path, content: null as string | null };
        }
      }),
    );
    for (const item of results) {
      if (item.content !== null) {
        files.push({ path: item.path, content: item.content });
      } else {
        failedFetches.push(item.path);
      }
    }
  }

  return {
    target: `${parsed.owner}/${parsed.repo}`,
    defaultBranch: ref!,
    totalTreeEntries: entries.length,
    matchedPaths: matched,
    files,
    truncated,
    failedFetches,
  };
}
