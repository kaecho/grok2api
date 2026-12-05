import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  normalizeUpstreamProviderBuild,
  resolveUpstreamTargetUserAgent,
  syncProviderBuildUserAgent,
} from "./provider-build-version.ts";

describe("syncProviderBuildUserAgent", () => {
  it("updates standard grok-shell User-Agent versions while preserving platform suffix", () => {
    assert.equal(
      syncProviderBuildUserAgent("grok-shell/1.0.60 (linux; x86_64)", "1.0.60", "1.0.104"),
      "grok-shell/1.0.104 (linux; x86_64)",
    );
    assert.equal(
      syncProviderBuildUserAgent("grok-shell/1.0.60 (darwin; arm64)", "1.0.60", "1.0.104"),
      "grok-shell/1.0.104 (darwin; arm64)",
    );
    assert.equal(
      syncProviderBuildUserAgent("grok-shell/1.0.60", "1.0.60", "1.0.104"),
      "grok-shell/1.0.104",
    );
  });

  it("stays synchronized across incremental manual typing and clear-then-retype edits", () => {
    let ua = "grok-shell/1.0.60 (linux; x86_64)";
    ua = syncProviderBuildUserAgent(ua, "1.0.60", "1.0.6");
    assert.equal(ua, "grok-shell/1.0.6 (linux; x86_64)");
    ua = syncProviderBuildUserAgent(ua, "1.0.6", "1.0.");
    assert.equal(ua, "grok-shell/1.0. (linux; x86_64)");
    ua = syncProviderBuildUserAgent(ua, "1.0.", "1.0.104");
    assert.equal(ua, "grok-shell/1.0.104 (linux; x86_64)");

    // Clear input completely, then start typing a new version.
    ua = syncProviderBuildUserAgent(ua, "1.0.104", "");
    assert.equal(ua, "grok-shell/1.0.104 (linux; x86_64)");
    ua = syncProviderBuildUserAgent(ua, "", "1");
    assert.equal(ua, "grok-shell/1 (linux; x86_64)");
    ua = syncProviderBuildUserAgent(ua, "1", "1.0.105");
    assert.equal(ua, "grok-shell/1.0.105 (linux; x86_64)");
  });

  it("populates a default grok-shell User-Agent when currentUA is empty", () => {
    assert.equal(
      syncProviderBuildUserAgent("", "1.0.60", "1.0.104"),
      "grok-shell/1.0.104 (linux; x86_64)",
    );
    assert.equal(
      syncProviderBuildUserAgent("   ", "1.0.60", "1.0.104"),
      "grok-shell/1.0.104 (linux; x86_64)",
    );
    assert.equal(syncProviderBuildUserAgent("", "1.0.60", ""), "");
  });

  it("leaves currentUA unchanged when nextVersion is blank or contains spaces", () => {
    const initial = "grok-shell/1.0.60 (linux; x86_64)";
    assert.equal(syncProviderBuildUserAgent(initial, "1.0.60", ""), initial);
    assert.equal(syncProviderBuildUserAgent(initial, "1.0.60", "   "), initial);
    assert.equal(syncProviderBuildUserAgent(initial, "1.0.60", "1.0.104 beta"), initial);
  });

  it("resyncs drifted grok-shell semver UAs without partial prefix corruption", () => {
    assert.equal(
      syncProviderBuildUserAgent("grok-shell/1.0.55 (linux; x86_64)", "1.0.60", "1.0.104"),
      "grok-shell/1.0.104 (linux; x86_64)",
    );
    assert.equal(
      syncProviderBuildUserAgent("grok-shell/1.0.600 (linux; x86_64)", "1.0.60", "1.0.104"),
      "grok-shell/1.0.104 (linux; x86_64)",
    );
  });

  it("does not clobber custom non-grok-shell User-Agents or custom non-semver tags", () => {
    const customUAs = [
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
      "custom-client/1.0.60 (linux; x86_64)",
      "grok-shell-fork/1.0.60 (linux; x86_64)",
      "xai-grok-build/1.0.60",
      "grok-shell/custom-tag (linux; x86_64)",
    ];
    for (const customUA of customUAs) {
      assert.equal(syncProviderBuildUserAgent(customUA, "1.0.60", "1.0.104"), customUA);
    }
  });
});

describe("resolveUpstreamTargetUserAgent", () => {
  it("links grok-shell UAs, preserves custom UAs, and uses upstream default when blank", () => {
    assert.equal(
      resolveUpstreamTargetUserAgent("grok-shell/1.0.60 (darwin; arm64)", "1.0.60", {
        clientVersion: "1.0.104",
        userAgent: "grok-shell/1.0.104 (linux; x86_64)",
      }),
      "grok-shell/1.0.104 (darwin; arm64)",
    );
    assert.equal(
      resolveUpstreamTargetUserAgent("custom-agent/2.0", "1.0.60", {
        clientVersion: "1.0.104",
        userAgent: "grok-shell/1.0.104 (linux; x86_64)",
      }),
      "custom-agent/2.0",
    );
    assert.equal(
      resolveUpstreamTargetUserAgent("", "1.0.60", {
        clientVersion: "1.0.104",
        userAgent: "grok-shell/1.0.104 (linux; arm64)",
      }),
      "grok-shell/1.0.104 (linux; arm64)",
    );
    assert.equal(
      resolveUpstreamTargetUserAgent("   ", "1.0.60", {
        clientVersion: "1.0.104",
      }),
      "grok-shell/1.0.104 (linux; x86_64)",
    );
  });
});

describe("normalizeUpstreamProviderBuild", () => {
  it("handles undefined, null, idle, ok, and error payloads cleanly", () => {
    assert.equal(normalizeUpstreamProviderBuild(undefined), undefined);
    assert.equal(normalizeUpstreamProviderBuild(null), undefined);

    assert.deepEqual(normalizeUpstreamProviderBuild({ status: "idle" }), {
      clientVersion: "",
      userAgent: "",
      source: "",
      checkedAt: undefined,
      status: "idle",
      error: undefined,
    });

    assert.deepEqual(
      normalizeUpstreamProviderBuild({
        clientVersion: "1.0.104",
        userAgent: "grok-shell/1.0.104 (linux; x86_64)",
        source: "x.ai/cli/stable",
        checkedAt: "2026-12-05T15:00:00Z",
        status: "ok",
        error: "",
      }),
      {
        clientVersion: "1.0.104",
        userAgent: "grok-shell/1.0.104 (linux; x86_64)",
        source: "x.ai/cli/stable",
        checkedAt: "2026-12-05T15:00:00Z",
        status: "ok",
        error: undefined,
      },
    );

    assert.deepEqual(
      normalizeUpstreamProviderBuild({
        clientVersion: "1.0.104",
        userAgent: "grok-shell/1.0.104 (linux; x86_64)",
        source: "x.ai/cli/stable",
        checkedAt: null,
        status: "error",
        error: "upstream timeout",
      }),
      {
        clientVersion: "1.0.104",
        userAgent: "grok-shell/1.0.104 (linux; x86_64)",
        source: "x.ai/cli/stable",
        checkedAt: undefined,
        status: "error",
        error: "upstream timeout",
      },
    );
  });
});
