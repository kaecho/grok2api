import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  egressScopesForProvider,
  hasEnabledIPv6StickyForProvider,
  isFallbackEligibleEgressNode,
  normalizeIPv6StickyBaseUsername,
  resolveEgressProxyMode,
  shortStickyUuid,
  validIPv6StickyProxyURL,
} from "./egress-proxy-mode.ts";

describe("resolveEgressProxyMode", () => {
  it("prefers explicit proxyMode over legacy proxyPool", () => {
    assert.equal(resolveEgressProxyMode({ proxyMode: "ipv6_sticky", proxyPool: false }), "ipv6_sticky");
    assert.equal(resolveEgressProxyMode({ proxyMode: "proxy_pool", proxyPool: false }), "proxy_pool");
    assert.equal(resolveEgressProxyMode({ proxyMode: "standard", proxyPool: true }), "standard");
  });

  it("derives mode from legacy proxyPool when proxyMode is absent", () => {
    assert.equal(resolveEgressProxyMode({ proxyPool: true }), "proxy_pool");
    assert.equal(resolveEgressProxyMode({ proxyPool: false }), "standard");
    assert.equal(resolveEgressProxyMode({}), "standard");
  });
});

describe("isFallbackEligibleEgressNode", () => {
  it("allows enabled standard non-account-bound proxies", () => {
    assert.equal(isFallbackEligibleEgressNode({
      enabled: true,
      proxyConfigured: true,
      proxyMode: "standard",
      proxyPool: false,
      accountBoundProxy: false,
    }), true);
  });

  it("excludes ipv6_sticky, proxy_pool, account-bound, disabled, and direct nodes", () => {
    assert.equal(isFallbackEligibleEgressNode({
      enabled: true, proxyConfigured: true, proxyMode: "ipv6_sticky", proxyPool: false, accountBoundProxy: true,
    }), false);
    assert.equal(isFallbackEligibleEgressNode({
      enabled: true, proxyConfigured: true, proxyMode: "ipv6_sticky", proxyPool: false, accountBoundProxy: false,
    }), false);
    assert.equal(isFallbackEligibleEgressNode({
      enabled: true, proxyConfigured: true, proxyMode: "proxy_pool", proxyPool: true, accountBoundProxy: false,
    }), false);
    assert.equal(isFallbackEligibleEgressNode({
      enabled: true, proxyConfigured: true, proxyMode: "standard", proxyPool: false, accountBoundProxy: true,
    }), false);
    assert.equal(isFallbackEligibleEgressNode({
      enabled: false, proxyConfigured: true, proxyMode: "standard", proxyPool: false, accountBoundProxy: false,
    }), false);
    assert.equal(isFallbackEligibleEgressNode({
      enabled: true, proxyConfigured: false, proxyMode: "standard", proxyPool: false, accountBoundProxy: false,
    }), false);
  });
});

describe("normalizeIPv6StickyBaseUsername", () => {
  it("extracts base username from plain, -random, -sticky, and -sticky-<key> forms", () => {
    assert.equal(normalizeIPv6StickyBaseUsername("emptysuns"), "emptysuns");
    assert.equal(normalizeIPv6StickyBaseUsername("emptysuns-random"), "emptysuns");
    assert.equal(normalizeIPv6StickyBaseUsername("emptysuns-sticky"), "emptysuns");
    assert.equal(normalizeIPv6StickyBaseUsername("emptysuns-sticky-a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"), "emptysuns");
  });

  it("rejects empty base usernames, malformed sticky suffixes, and oversized base usernames", () => {
    assert.equal(normalizeIPv6StickyBaseUsername(""), null);
    assert.equal(normalizeIPv6StickyBaseUsername("-sticky"), null);
    assert.equal(normalizeIPv6StickyBaseUsername("-random"), null);
    assert.equal(normalizeIPv6StickyBaseUsername("emptysuns-sticky-"), null);
    assert.equal(normalizeIPv6StickyBaseUsername("emptysuns-sticky-invalid space"), null);
    assert.equal(normalizeIPv6StickyBaseUsername("emptysuns-sticky-" + "a".repeat(65)), null);
    assert.equal(normalizeIPv6StickyBaseUsername("u".repeat(211)), "u".repeat(211));
    assert.equal(normalizeIPv6StickyBaseUsername("u".repeat(212)), null);
  });
});

describe("validIPv6StickyProxyURL", () => {
  it("accepts valid socks5 and socks5h URLs with credentials", () => {
    assert.equal(validIPv6StickyProxyURL("socks5://emptysuns-sticky:emptysuns@129.152.5.138:1080"), true);
    assert.equal(validIPv6StickyProxyURL("socks5h://emptysuns-sticky:emptysuns@129.152.5.138:1080"), true);
    assert.equal(validIPv6StickyProxyURL("socks5://emptysuns:emptysuns@129.152.5.138:1080"), true);
    assert.equal(validIPv6StickyProxyURL("socks5://emptysuns-random:emptysuns@129.152.5.138:1080"), true);
    assert.equal(validIPv6StickyProxyURL("socks5://emptysuns-sticky-a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d:emptysuns@129.152.5.138:1080"), true);
  });

  it("rejects non-SOCKS5 schemes, missing credentials, placeholders, query strings, and oversized credentials", () => {
    assert.equal(validIPv6StickyProxyURL(""), false);
    assert.equal(validIPv6StickyProxyURL("http://emptysuns-sticky:emptysuns@129.152.5.138:1080"), false);
    assert.equal(validIPv6StickyProxyURL("https://emptysuns-sticky:emptysuns@129.152.5.138:1080"), false);
    assert.equal(validIPv6StickyProxyURL("socks4://emptysuns-sticky:emptysuns@129.152.5.138:1080"), false);
    assert.equal(validIPv6StickyProxyURL("vless://a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d@129.152.5.138:1080"), false);
    assert.equal(validIPv6StickyProxyURL("socks5://129.152.5.138:1080"), false);
    assert.equal(validIPv6StickyProxyURL("socks5://emptysuns-sticky@129.152.5.138:1080"), false);
    assert.equal(validIPv6StickyProxyURL("socks5://:emptysuns@129.152.5.138:1080"), false);
    assert.equal(validIPv6StickyProxyURL("socks5://emptysuns-sticky-{account}:emptysuns@129.152.5.138:1080"), false);
    assert.equal(validIPv6StickyProxyURL("socks5://emptysuns-sticky:emptysuns@129.152.5.138:1080?foo=bar"), false);
    assert.equal(validIPv6StickyProxyURL(`socks5://emptysuns-sticky:${"p".repeat(256)}@129.152.5.138:1080`), false);
    assert.equal(validIPv6StickyProxyURL(`socks5://${"u".repeat(212)}-sticky:pass@129.152.5.138:1080`), false);
  });
});

describe("shortStickyUuid", () => {
  it("returns the first 8 characters of a trimmed UUID", () => {
    assert.equal(shortStickyUuid("a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"), "a1b2c3d4");
    assert.equal(shortStickyUuid("  f9e8d7c6-b5a4-4321-9876-543210fedcba  "), "f9e8d7c6");
  });
});

describe("egressScopesForProvider", () => {
  it("maps each account provider to its primary and asset egress scopes", () => {
    assert.deepEqual(egressScopesForProvider("grok_build"), ["grok_build"]);
    assert.deepEqual(egressScopesForProvider("grok_web"), ["grok_web", "grok_web_asset"]);
    assert.deepEqual(egressScopesForProvider("grok_console"), ["grok_console", "grok_console_asset"]);
    assert.deepEqual(egressScopesForProvider("unknown"), []);
  });
});

describe("hasEnabledIPv6StickyForProvider", () => {
  it("returns true only when an enabled ipv6_sticky node exists in the provider's scopes", () => {
    const nodes = [
      { enabled: true, scope: "grok_build", proxyMode: "ipv6_sticky" as const, proxyPool: false },
      { enabled: true, scope: "grok_console", proxyMode: "proxy_pool" as const, proxyPool: true },
      { enabled: false, scope: "grok_web", proxyMode: "ipv6_sticky" as const, proxyPool: false },
    ];
    assert.equal(hasEnabledIPv6StickyForProvider(nodes, "grok_build"), true);
    assert.equal(hasEnabledIPv6StickyForProvider(nodes, "grok_web"), false);
    assert.equal(hasEnabledIPv6StickyForProvider(nodes, "grok_console"), false);
    assert.equal(hasEnabledIPv6StickyForProvider(undefined, "grok_build"), false);
    assert.equal(hasEnabledIPv6StickyForProvider([], "grok_build"), false);
    assert.equal(hasEnabledIPv6StickyForProvider(nodes, "unknown"), false);
  });

  it("matches asset scopes for grok_web and grok_console without cross-provider leakage", () => {
    const webAssetOnly = [
      { enabled: true, scope: "grok_web_asset", proxyMode: "ipv6_sticky" as const, proxyPool: false },
    ];
    assert.equal(hasEnabledIPv6StickyForProvider(webAssetOnly, "grok_web"), true);
    assert.equal(hasEnabledIPv6StickyForProvider(webAssetOnly, "grok_console"), false);
    assert.equal(hasEnabledIPv6StickyForProvider(webAssetOnly, "grok_build"), false);

    const consoleAssetOnly = [
      { enabled: true, scope: "grok_console_asset", proxyMode: "ipv6_sticky" as const, proxyPool: false },
    ];
    assert.equal(hasEnabledIPv6StickyForProvider(consoleAssetOnly, "grok_console"), true);
    assert.equal(hasEnabledIPv6StickyForProvider(consoleAssetOnly, "grok_web"), false);
    assert.equal(hasEnabledIPv6StickyForProvider(consoleAssetOnly, "grok_build"), false);
  });

  it("ignores legacy proxy_pool or standard nodes without ipv6_sticky mode", () => {
    const legacyNodes = [
      { enabled: true, scope: "grok_console", proxyPool: true },
      { enabled: true, scope: "grok_build", proxyPool: false },
      { enabled: true, scope: "grok_web", proxyMode: "standard" as const, proxyPool: false },
    ];
    assert.equal(hasEnabledIPv6StickyForProvider(legacyNodes, "grok_build"), false);
    assert.equal(hasEnabledIPv6StickyForProvider(legacyNodes, "grok_web"), false);
    assert.equal(hasEnabledIPv6StickyForProvider(legacyNodes, "grok_console"), false);
  });
});
