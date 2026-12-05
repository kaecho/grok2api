export type UpstreamProviderBuildStatus = "idle" | "ok" | "error";

export type UpstreamProviderBuildDTO = {
  clientVersion: string;
  userAgent: string;
  source: string;
  checkedAt?: string;
  status: UpstreamProviderBuildStatus;
  error?: string;
};

export type UpstreamProviderBuildWireDTO = {
  clientVersion?: string | null;
  userAgent?: string | null;
  source?: string | null;
  checkedAt?: string | null;
  status: UpstreamProviderBuildStatus;
  error?: string | null;
};

const DEFAULT_PROVIDER_BUILD_UA_SUFFIX = " (linux; x86_64)";
const GROK_SHELL_PREFIX = "grok-shell/";
const GROK_SHELL_SEMVER_UA_PATTERN = /^(\s*grok-shell\/)(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)((?:\s.*)?)$/;

/**
 * Keeps the `grok-shell/<ver>` token inside `User-Agent` synchronized when editing `clientVersion`,
 * preserving platform suffixes and leaving custom non-`grok-shell/` User-Agents untouched.
 */
export function syncProviderBuildUserAgent(
  currentUA: string,
  prevVersion: string,
  nextVersion: string,
): string {
  const next = nextVersion.trim();
  if (!next || /\s/.test(next)) {
    return currentUA;
  }

  const trimmedUA = currentUA.trim();
  if (!trimmedUA) {
    return `${GROK_SHELL_PREFIX}${next}${DEFAULT_PROVIDER_BUILD_UA_SUFFIX}`;
  }

  const leadingWhitespace = currentUA.slice(0, currentUA.length - currentUA.trimStart().length);
  const body = currentUA.slice(leadingWhitespace.length);
  const prev = prevVersion.trim();

  if (prev && body.startsWith(`${GROK_SHELL_PREFIX}${prev}`)) {
    const afterPrev = body.slice(GROK_SHELL_PREFIX.length + prev.length);
    if (afterPrev === "" || /^\s/.test(afterPrev)) {
      return `${leadingWhitespace}${GROK_SHELL_PREFIX}${next}${afterPrev}`;
    }
  }

  const semverMatch = currentUA.match(GROK_SHELL_SEMVER_UA_PATTERN);
  if (semverMatch) {
    return `${semverMatch[1]}${next}${semverMatch[3]}`;
  }

  return currentUA;
}

/**
 * Computes the linked User-Agent to populate when syncing the form to an upstream version.
 * Uses `syncProviderBuildUserAgent` when a User-Agent is already set (preserving platform suffix
 * or custom non-`grok-shell/` UA), and falls back to the upstream default User-Agent when blank.
 */
export function resolveUpstreamTargetUserAgent(
  currentUA: string,
  currentVersion: string,
  upstream: { clientVersion: string; userAgent?: string },
): string {
  const nextVersion = upstream.clientVersion.trim();
  if (!nextVersion) return currentUA;
  if (!currentUA.trim()) {
    return upstream.userAgent?.trim() || `${GROK_SHELL_PREFIX}${nextVersion}${DEFAULT_PROVIDER_BUILD_UA_SUFFIX}`;
  }
  return syncProviderBuildUserAgent(currentUA, currentVersion, nextVersion);
}

export function normalizeUpstreamProviderBuild(
  raw: UpstreamProviderBuildWireDTO | null | undefined,
): UpstreamProviderBuildDTO | undefined {
  if (!raw) return undefined;
  return {
    clientVersion: raw.clientVersion ?? "",
    userAgent: raw.userAgent ?? "",
    source: raw.source ?? "",
    checkedAt: raw.checkedAt || undefined,
    status: raw.status,
    error: raw.error || undefined,
  };
}
