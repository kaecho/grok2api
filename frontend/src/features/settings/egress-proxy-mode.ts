export type EgressProxyMode = "standard" | "proxy_pool" | "ipv6_sticky";

export const EGRESS_PROXY_MODES = ["standard", "proxy_pool", "ipv6_sticky"] as const;

const STICKY_SUFFIX = "-sticky";
const RANDOM_SUFFIX = "-random";
const STICKY_KEY_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;
const UUID_BYTE_LENGTH = 36;
const MAX_SOCKS5_CREDENTIAL_BYTES = 255;
const textEncoder = new TextEncoder();

function utf8ByteLength(value: string): number {
  return textEncoder.encode(value).length;
}

export function resolveEgressProxyMode(node: { proxyMode?: EgressProxyMode; proxyPool?: boolean }): EgressProxyMode {
  if (node.proxyMode === "standard" || node.proxyMode === "proxy_pool" || node.proxyMode === "ipv6_sticky") {
    return node.proxyMode;
  }
  return node.proxyPool ? "proxy_pool" : "standard";
}

export function isFallbackEligibleEgressNode(node: {
  enabled: boolean;
  proxyConfigured: boolean;
  proxyMode?: EgressProxyMode;
  proxyPool: boolean;
  accountBoundProxy: boolean;
}): boolean {
  const mode = resolveEgressProxyMode(node);
  return node.enabled
    && node.proxyConfigured
    && mode === "standard"
    && !node.proxyPool
    && !node.accountBoundProxy;
}

/**
 * Extracts the base username for ipv6-subnet-proxy sticky routing.
 * Strips trailing `-sticky`, `-sticky-<validKey>` (via lastIndexOf("-sticky")),
 * or `-random`, and validates that `<base>-sticky-<uuid>` fits RFC 1929's 255-byte limit.
 */
export function normalizeIPv6StickyBaseUsername(username: string): string | null {
  if (!username) return null;

  let base = username;
  const stickyIndex = username.lastIndexOf(STICKY_SUFFIX);
  if (stickyIndex >= 0) {
    const rest = username.slice(stickyIndex + STICKY_SUFFIX.length);
    if (rest === "") {
      base = username.slice(0, stickyIndex);
    } else if (rest.startsWith("-") && STICKY_KEY_PATTERN.test(rest.slice(1))) {
      base = username.slice(0, stickyIndex);
    } else {
      return null;
    }
  } else if (username.endsWith(RANDOM_SUFFIX)) {
    base = username.slice(0, -RANDOM_SUFFIX.length);
  }

  if (!base) return null;
  if (utf8ByteLength(base) + STICKY_SUFFIX.length + 1 + UUID_BYTE_LENGTH > MAX_SOCKS5_CREDENTIAL_BYTES) {
    return null;
  }
  return base;
}

/**
 * Fast client-side validation for ipv6-subnet-proxy sticky URLs; the backend remains authoritative.
 */
export function validIPv6StickyProxyURL(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > 8192) return false;
  if ([...trimmed].some((char) => {
    const code = char.charCodeAt(0);
    return code <= 0x1f || code === 0x7f;
  })) return false;
  if (trimmed.includes("{account}")) return false;

  try {
    const parsed = new URL(trimmed);
    const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
    if (scheme !== "socks5" && scheme !== "socks5h") return false;
    if (!parsed.host || !parsed.hostname) return false;
    if (parsed.search || parsed.hash || (parsed.pathname !== "" && parsed.pathname !== "/")) return false;

    const username = decodeURIComponent(parsed.username);
    const password = decodeURIComponent(parsed.password);
    if (!username || !password) return false;
    if (utf8ByteLength(password) > MAX_SOCKS5_CREDENTIAL_BYTES) return false;

    return normalizeIPv6StickyBaseUsername(username) !== null;
  } catch {
    return false;
  }
}

export function shortStickyUuid(uuid: string): string {
  return uuid.trim().slice(0, 8);
}
