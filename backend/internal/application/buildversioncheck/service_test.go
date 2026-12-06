package buildversioncheck

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	settingsapp "github.com/chenyme/grok2api/backend/internal/application/settings"
	settingsdomain "github.com/chenyme/grok2api/backend/internal/domain/settings"
	"github.com/chenyme/grok2api/backend/internal/infra/config"
	"github.com/chenyme/grok2api/backend/internal/repository"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

type settingsRepoStub struct {
	mu          sync.Mutex
	value       settingsdomain.Config
	updatedAt   time.Time
	revision    uint64
	found       bool
	saveCalls   int
	onBeforeSav func(*settingsRepoStub)
}

func (r *settingsRepoStub) Get(context.Context) (settingsdomain.Config, time.Time, uint64, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.value, r.updatedAt, r.revision, r.found, nil
}

func (r *settingsRepoStub) Save(_ context.Context, value settingsdomain.Config, expectedRevision uint64) (time.Time, uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.saveCalls++
	if r.onBeforeSav != nil {
		hook := r.onBeforeSav
		r.onBeforeSav = nil
		hook(r)
	}
	if expectedRevision != r.revision {
		return time.Time{}, 0, repository.ErrConflict
	}
	r.value = value
	r.updatedAt = time.Now().UTC()
	r.revision++
	r.found = true
	return r.updatedAt, r.revision, nil
}

func testConfig(t *testing.T) config.Config {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	content := "secrets:\n  jwtSecret: \"12345678901234567890123456789012\"\n  credentialEncryptionKey: \"" + key + "\"\nbootstrapAdmin:\n  password: \"strong-password\"\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestSnapshotIdleDefaultsAndJSON(t *testing.T) {
	service := NewService(nil)
	snap := service.Snapshot()
	if snap.Status != StatusIdle || snap.ClientVersion != "" || snap.UserAgent != "" || snap.Source != "" || snap.CheckedAt != nil || snap.Error != "" {
		t.Fatalf("idle snapshot = %#v", snap)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "checkedAt") || strings.Contains(string(raw), "error") {
		t.Fatalf("idle snapshot JSON should omit checkedAt and error: %s", raw)
	}
}

func TestCheckPrimaryEndpointSuccess(t *testing.T) {
	now := time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)
	var requested []string
	var seenUA string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requested = append(requested, req.URL.String())
		seenUA = req.Header.Get("User-Agent")
		if req.URL.String() != DefaultPrimaryURL {
			t.Fatalf("unexpected fallback call to %s", req.URL.String())
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("1.0.104\n")),
			Header:     make(http.Header),
		}, nil
	})}
	service := NewService(nil, WithHTTPClient(client), WithNow(func() time.Time { return now }))
	snap := service.Check(context.Background())
	if snap.Status != StatusOK || snap.ClientVersion != "1.0.104" || snap.UserAgent != "grok-shell/1.0.104 (linux; x86_64)" || snap.Source != "x.ai/cli/stable" || snap.Error != "" {
		t.Fatalf("snapshot = %#v", snap)
	}
	if snap.CheckedAt == nil || !snap.CheckedAt.Equal(now) {
		t.Fatalf("checkedAt = %v, want %v", snap.CheckedAt, now)
	}
	if len(requested) != 1 {
		t.Fatalf("requested = %v", requested)
	}
	wantUA := DefaultUserAgent(config.RecommendedBuildClientVersion)
	if seenUA != wantUA || strings.Contains(strings.ToLower(seenUA), "grok2api") {
		t.Fatalf("outbound User-Agent = %q, want %q", seenUA, wantUA)
	}
}

func TestCheckFallbackChainPrimaryToGCSToNPM(t *testing.T) {
	t.Run("primary_503_falls_back_to_gcs", func(t *testing.T) {
		var calls []string
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls = append(calls, req.URL.String())
			ua := req.Header.Get("User-Agent")
			if !strings.HasPrefix(ua, "grok-shell/") || strings.Contains(strings.ToLower(ua), "grok2api") {
				t.Fatalf("unexpected User-Agent %q on %s", ua, req.URL.String())
			}
			switch req.URL.String() {
			case DefaultPrimaryURL:
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("unavailable")), Header: make(http.Header)}, nil
			case DefaultGCSURL:
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(" 1.0.104 \n")), Header: make(http.Header)}, nil
			default:
				t.Fatalf("unexpected request to %s", req.URL.String())
				return nil, nil
			}
		})}
		service := NewService(nil, WithHTTPClient(client))
		snap := service.Check(context.Background())
		if snap.Status != StatusOK || snap.ClientVersion != "1.0.104" || snap.Source != "storage.googleapis.com/grok-build-public-artifacts/cli/stable" {
			t.Fatalf("snapshot = %#v", snap)
		}
		if len(calls) != 2 || calls[0] != DefaultPrimaryURL || calls[1] != DefaultGCSURL {
			t.Fatalf("calls = %v", calls)
		}
	})

	t.Run("primary_network_and_gcs_invalid_falls_back_to_npm", func(t *testing.T) {
		var calls []string
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls = append(calls, req.URL.String())
			ua := req.Header.Get("User-Agent")
			if !strings.HasPrefix(ua, "grok-shell/") || strings.Contains(strings.ToLower(ua), "grok2api") {
				t.Fatalf("unexpected User-Agent %q on %s", ua, req.URL.String())
			}
			switch req.URL.String() {
			case DefaultPrimaryURL:
				return nil, errors.New("connection reset")
			case DefaultGCSURL:
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("<html>not a version</html>")), Header: make(http.Header)}, nil
			case DefaultNPMURL:
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"alpha":"1.0.105","latest":"1.0.104"}`)), Header: make(http.Header)}, nil
			default:
				t.Fatalf("unexpected request to %s", req.URL.String())
				return nil, nil
			}
		})}
		service := NewService(nil, WithHTTPClient(client))
		snap := service.Check(context.Background())
		if snap.Status != StatusOK || snap.ClientVersion != "1.0.104" || snap.UserAgent != "grok-shell/1.0.104 (linux; x86_64)" || snap.Source != "registry.npmjs.org/@xai-official/grok" {
			t.Fatalf("snapshot = %#v", snap)
		}
		if len(calls) != 3 {
			t.Fatalf("calls = %v", calls)
		}
	})
}

func TestCheckErrorRetainsLastKnownGoodSnapshot(t *testing.T) {
	failAll := false
	t1 := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)
	currentTime := t1
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if failAll {
			return nil, errors.New("upstream down")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("1.0.104")), Header: make(http.Header)}, nil
	})}
	service := NewService(nil, WithHTTPClient(client), WithNow(func() time.Time { return currentTime }))
	first := service.Check(context.Background())
	if first.Status != StatusOK || first.ClientVersion != "1.0.104" {
		t.Fatalf("first = %#v", first)
	}
	failAll = true
	currentTime = t2
	second := service.Check(context.Background())
	if second.Status != StatusError || second.Error == "" {
		t.Fatalf("second = %#v", second)
	}
	if second.ClientVersion != "1.0.104" || second.UserAgent != "grok-shell/1.0.104 (linux; x86_64)" || second.Source != "x.ai/cli/stable" {
		t.Fatalf("last known good values were not preserved: %#v", second)
	}
	if second.CheckedAt == nil || !second.CheckedAt.Equal(t2) {
		t.Fatalf("second checkedAt = %v, want %v", second.CheckedAt, t2)
	}
}

func TestStrictSemverValidationAndBodyCaps(t *testing.T) {
	validCases := []string{"1.0.104", "0.2.93", "2.0.13", "10.20.30"}
	for _, v := range validCases {
		if !IsStrictSemver(v) {
			t.Fatalf("expected %q to be strict semver", v)
		}
	}
	invalidCases := []string{
		"",
		"v1.0.104",
		"1.0.104-alpha.1",
		"1.0.104+build.1",
		"1.0",
		"1.0.104.1",
		"01.0.104",
		"1.00.104",
		"1.0.01",
		"-1.0.0",
		"1.0.abc",
		"1.0.104 extra",
	}
	for _, v := range invalidCases {
		if IsStrictSemver(v) {
			t.Fatalf("expected %q to be rejected as strict semver", v)
		}
	}

	// Oversized plain text (> 64B) and oversized response (> 64 KiB) are rejected.
	longPlain := strings.Repeat("1", 65) + ".0.0"
	oversized := strings.Repeat("a", maxResponseBytes+10)
	for name, body := range map[string]string{
		"over_64B_plaintext": longPlain,
		"over_64KiB_body":    oversized,
		"prerelease":         "1.0.105-alpha.1",
		"v_prefix":           "v1.0.104",
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, body)
			}))
			defer srv.Close()
			service := NewService(nil,
				WithHTTPClient(srv.Client()),
				WithEndpoints([]Endpoint{{Name: "test", URL: srv.URL, Kind: EndpointPlainText}}),
			)
			snap := service.Check(context.Background())
			if snap.Status != StatusError || snap.ClientVersion != "" {
				t.Fatalf("expected error for %s, got %#v", name, snap)
			}
		})
	}
}

func TestCheckSingleflightDeduplicatesConcurrentCallers(t *testing.T) {
	var hits atomic.Int32
	gate := make(chan struct{})
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		hits.Add(1)
		<-gate
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("1.0.104")), Header: make(http.Header)}, nil
	})}
	service := NewService(nil, WithHTTPClient(client))

	const callers = 8
	results := make([]Snapshot, callers)
	var wg sync.WaitGroup
	wg.Add(callers)
	for i := range callers {
		go func(idx int) {
			defer wg.Done()
			results[idx] = service.Check(context.Background())
		}(i)
	}
	time.Sleep(20 * time.Millisecond)
	close(gate)
	wg.Wait()

	if got := hits.Load(); got != 1 {
		t.Fatalf("upstream hits = %d, want 1", got)
	}
	for i, snap := range results {
		if snap.Status != StatusOK || snap.ClientVersion != "1.0.104" {
			t.Fatalf("caller %d snapshot = %#v", i, snap)
		}
	}
}

func TestSyncUserAgentVersion(t *testing.T) {
	tests := []struct {
		name      string
		currentUA string
		oldVer    string
		newVer    string
		want      string
	}{
		{
			name:      "empty_ua_uses_default_linux_format",
			currentUA: "",
			oldVer:    "1.0.60",
			newVer:    "1.0.104",
			want:      "grok-shell/1.0.104 (linux; x86_64)",
		},
		{
			name:      "standard_linux_ua_updated",
			currentUA: "grok-shell/1.0.60 (linux; x86_64)",
			oldVer:    "1.0.60",
			newVer:    "1.0.104",
			want:      "grok-shell/1.0.104 (linux; x86_64)",
		},
		{
			name:      "preserves_darwin_arm64_platform_suffix",
			currentUA: "grok-shell/1.0.60 (darwin; arm64)",
			oldVer:    "1.0.60",
			newVer:    "1.0.104",
			want:      "grok-shell/1.0.104 (darwin; arm64)",
		},
		{
			name:      "replaces_diverged_semver_token_preserving_suffix",
			currentUA: "grok-shell/1.0.40 (darwin; arm64)",
			oldVer:    "1.0.60",
			newVer:    "1.0.104",
			want:      "grok-shell/1.0.104 (darwin; arm64)",
		},
		{
			name:      "no_partial_prefix_corruption_on_old_version",
			currentUA: "grok-shell/1.0.60 (linux; x86_64)",
			oldVer:    "1.0.6",
			newVer:    "1.0.104",
			want:      "grok-shell/1.0.104 (linux; x86_64)",
		},
		{
			name:      "no_platform_suffix",
			currentUA: "grok-shell/1.0.60",
			oldVer:    "1.0.60",
			newVer:    "1.0.104",
			want:      "grok-shell/1.0.104",
		},
		{
			name:      "prerelease_token_replaced",
			currentUA: "grok-shell/1.0.60-alpha.1 (linux; x86_64)",
			oldVer:    "1.0.60",
			newVer:    "1.0.104",
			want:      "grok-shell/1.0.104 (linux; x86_64)",
		},
		{
			name:      "custom_non_shell_ua_preserved",
			currentUA: "MyCustomProxy/3.2 (linux; x86_64)",
			oldVer:    "1.0.60",
			newVer:    "1.0.104",
			want:      "MyCustomProxy/3.2 (linux; x86_64)",
		},
		{
			name:      "custom_grok_shell_non_semver_token_preserved",
			currentUA: "grok-shell/custom-internal (linux; x86_64)",
			oldVer:    "1.0.60",
			newVer:    "1.0.104",
			want:      "grok-shell/custom-internal (linux; x86_64)",
		},
		{
			name:      "empty_new_version_leaves_ua_intact",
			currentUA: "grok-shell/1.0.60 (linux; x86_64)",
			oldVer:    "1.0.60",
			newVer:    "",
			want:      "grok-shell/1.0.60 (linux; x86_64)",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := SyncUserAgentVersion(tc.currentUA, tc.oldVer, tc.newVer); got != tc.want {
				t.Fatalf("SyncUserAgentVersion(%q, %q, %q) = %q, want %q", tc.currentUA, tc.oldVer, tc.newVer, got, tc.want)
			}
		})
	}
}

func TestAutoSyncGuardrailsAndHotReload(t *testing.T) {
	t.Run("same_major_monotonic_syncs_and_hot_reloads", func(t *testing.T) {
		cfg := testConfig(t)
		cfg.Provider.Build.ClientVersion = "1.0.60"
		cfg.Provider.Build.UserAgent = "grok-shell/1.0.60 (darwin; arm64)"
		cfg.Provider.Build.AutoSyncClientVersion = true

		repo := &settingsRepoStub{}
		var appliedCfg config.Config
		applyCalls := 0
		notifyCalls := 0
		settingsSvc := settingsapp.NewService(cfg, time.Time{}, 0, repo,
			func(context.Context) { notifyCalls++ },
			func(next config.Config) {
				applyCalls++
				appliedCfg = next
			},
		)

		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("1.0.104")), Header: make(http.Header)}, nil
		})}
		checker := NewService(settingsSvc, WithHTTPClient(client))
		result, err := checker.CheckAndAutoSync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !result.Applied || result.ProviderBuild.ClientVersion != "1.0.104" || result.ProviderBuild.UserAgent != "grok-shell/1.0.104 (darwin; arm64)" {
			t.Fatalf("result = %#v", result)
		}
		if applyCalls != 1 || notifyCalls != 1 {
			t.Fatalf("applyCalls=%d notifyCalls=%d, want 1 each", applyCalls, notifyCalls)
		}
		if appliedCfg.Provider.Build.ClientVersion != "1.0.104" || appliedCfg.Provider.Build.UserAgent != "grok-shell/1.0.104 (darwin; arm64)" {
			t.Fatalf("applied build config = %#v", appliedCfg.Provider.Build)
		}
		if repo.revision != 1 || repo.value.ProviderBuild.ClientVersion != "1.0.104" {
			t.Fatalf("repo state = revision:%d build:%#v", repo.revision, repo.value.ProviderBuild)
		}
	})

	t.Run("blocks_major_version_jump_1x_to_2x", func(t *testing.T) {
		cfg := testConfig(t)
		cfg.Provider.Build.ClientVersion = "1.0.60"
		cfg.Provider.Build.AutoSyncClientVersion = true
		repo := &settingsRepoStub{}
		settingsSvc := settingsapp.NewService(cfg, time.Time{}, 0, repo, nil, nil)

		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("2.0.13")), Header: make(http.Header)}, nil
		})}
		checker := NewService(settingsSvc, WithHTTPClient(client))
		result, err := checker.CheckAndAutoSync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if result.Applied {
			t.Fatalf("major version jump 1.0.60 -> 2.0.13 must be blocked: %#v", result)
		}
		if result.Upstream.Status != StatusOK || result.Upstream.ClientVersion != "2.0.13" {
			t.Fatalf("upstream snapshot = %#v", result.Upstream)
		}
		if settingsSvc.Get().Config.ProviderBuild.ClientVersion != "1.0.60" || repo.saveCalls != 0 {
			t.Fatalf("settings were unexpectedly mutated: version=%q saves=%d", settingsSvc.Get().Config.ProviderBuild.ClientVersion, repo.saveCalls)
		}
	})

	t.Run("blocks_monotonic_downgrade_and_equal_noop", func(t *testing.T) {
		for _, currentVer := range []string{"1.0.105", "1.0.104"} {
			t.Run(currentVer, func(t *testing.T) {
				cfg := testConfig(t)
				cfg.Provider.Build.ClientVersion = currentVer
				cfg.Provider.Build.UserAgent = DefaultUserAgent(currentVer)
				cfg.Provider.Build.AutoSyncClientVersion = true
				repo := &settingsRepoStub{}
				settingsSvc := settingsapp.NewService(cfg, time.Time{}, 0, repo, nil, nil)

				client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("1.0.104")), Header: make(http.Header)}, nil
				})}
				checker := NewService(settingsSvc, WithHTTPClient(client))
				result, err := checker.CheckAndAutoSync(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if result.Applied || repo.saveCalls != 0 || settingsSvc.Get().Config.ProviderBuild.ClientVersion != currentVer {
					t.Fatalf("unexpected auto-sync for current=%s: result=%#v saves=%d", currentVer, result, repo.saveCalls)
				}
			})
		}
	})

	t.Run("skips_when_auto_sync_disabled", func(t *testing.T) {
		cfg := testConfig(t)
		cfg.Provider.Build.ClientVersion = "1.0.60"
		cfg.Provider.Build.AutoSyncClientVersion = false
		repo := &settingsRepoStub{}
		settingsSvc := settingsapp.NewService(cfg, time.Time{}, 0, repo, nil, nil)

		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("1.0.104")), Header: make(http.Header)}, nil
		})}
		checker := NewService(settingsSvc, WithHTTPClient(client))
		result, err := checker.CheckAndAutoSync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if result.Applied || repo.saveCalls != 0 || result.Upstream.ClientVersion != "1.0.104" {
			t.Fatalf("result=%#v saves=%d", result, repo.saveCalls)
		}
	})

	t.Run("fails_open_on_upstream_error", func(t *testing.T) {
		cfg := testConfig(t)
		cfg.Provider.Build.ClientVersion = "1.0.60"
		cfg.Provider.Build.AutoSyncClientVersion = true
		repo := &settingsRepoStub{}
		settingsSvc := settingsapp.NewService(cfg, time.Time{}, 0, repo, nil, nil)

		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("network unreachable")
		})}
		checker := NewService(settingsSvc, WithHTTPClient(client))
		result, err := checker.CheckAndAutoSync(context.Background())
		if err != nil {
			t.Fatalf("upstream error must fail open, got err=%v", err)
		}
		if result.Applied || result.Upstream.Status != StatusError || repo.saveCalls != 0 {
			t.Fatalf("result=%#v saves=%d", result, repo.saveCalls)
		}
	})
}

func TestExplicitForceApplyOverridesAutoSyncFlagAndDifference(t *testing.T) {
	cfg := testConfig(t)
	cfg.Provider.Build.ClientVersion = "1.0.105"
	cfg.Provider.Build.UserAgent = "grok-shell/1.0.105 (linux; x86_64)"
	cfg.Provider.Build.AutoSyncClientVersion = false
	repo := &settingsRepoStub{}
	var applied config.Config
	settingsSvc := settingsapp.NewService(cfg, time.Time{}, 0, repo, nil, func(next config.Config) { applied = next })

	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("1.0.104")), Header: make(http.Header)}, nil
	})}
	checker := NewService(settingsSvc, WithHTTPClient(client))
	result, err := checker.CheckAndSync(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Applied || result.ProviderBuild.ClientVersion != "1.0.104" || result.ProviderBuild.UserAgent != "grok-shell/1.0.104 (linux; x86_64)" {
		t.Fatalf("result = %#v", result)
	}
	if applied.Provider.Build.ClientVersion != "1.0.104" || applied.Provider.Build.AutoSyncClientVersion {
		t.Fatalf("applied = %#v", applied.Provider.Build)
	}
	// Repeating forceApply when already synced is a clean no-op.
	second, err := checker.CheckAndSync(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if second.Applied || repo.saveCalls != 1 {
		t.Fatalf("second forceApply should be no-op: second=%#v saves=%d", second, repo.saveCalls)
	}
}

func TestAutoSyncHandlesOptimisticLockConflictByReloading(t *testing.T) {
	cfg := testConfig(t)
	cfg.Provider.Build.ClientVersion = "1.0.60"
	cfg.Provider.Build.UserAgent = "grok-shell/1.0.60 (linux; x86_64)"
	cfg.Provider.Build.AutoSyncClientVersion = true

	// Seed revision 1 in repo so ReloadPersisted works after a simulated concurrent write.
	repo := &settingsRepoStub{}
	settingsSvc := settingsapp.NewService(cfg, time.Time{}, 0, repo, nil, nil)
	seedSnap, err := settingsSvc.Update(context.Background(), 0, settingsSvc.Get().Config)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate another replica updating an unrelated setting (revision 1 -> 2) right before our first Save.
	repo.onBeforeSav = func(r *settingsRepoStub) {
		r.value.Server.MaxConcurrentRequests = 4096
		r.revision++
		r.updatedAt = time.Now().UTC()
	}

	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("1.0.104")), Header: make(http.Header)}, nil
	})}
	checker := NewService(settingsSvc, WithHTTPClient(client))
	result, err := checker.CheckAndAutoSync(context.Background())
	if err != nil {
		t.Fatalf("expected conflict retry to succeed, got err=%v", err)
	}
	if !result.Applied || result.ProviderBuild.ClientVersion != "1.0.104" {
		t.Fatalf("result = %#v", result)
	}
	if got := settingsSvc.Get(); got.Revision <= seedSnap.Revision || got.Config.Server.MaxConcurrentRequests != 4096 {
		t.Fatalf("concurrent update was lost during retry: %#v", got)
	}
}

type settingsStoreStub struct {
	pb settingsapp.ProviderBuildConfig
}

func (s settingsStoreStub) Get() settingsapp.Snapshot {
	return settingsapp.Snapshot{
		Config: settingsapp.EditableConfig{
			ProviderBuild: s.pb,
		},
	}
}

func (s settingsStoreStub) UpdateProviderBuildClientVersion(context.Context, uint64, string, string) (settingsapp.Snapshot, error) {
	return s.Get(), nil
}

func (s settingsStoreStub) ReloadPersisted(context.Context) error {
	return nil
}

func TestCheckOutboundUserAgentNeverLeaksGrok2API(t *testing.T) {
	t.Run("configured_provider_build_ua_used_across_endpoints_and_updates_after_sync", func(t *testing.T) {
		cfg := testConfig(t)
		cfg.Provider.Build.ClientVersion = "1.0.88"
		cfg.Provider.Build.UserAgent = "grok-shell/1.0.88 (darwin; arm64)"
		cfg.Provider.Build.AutoSyncClientVersion = true
		repo := &settingsRepoStub{}
		settingsSvc := settingsapp.NewService(cfg, time.Time{}, 0, repo, nil, nil)

		var seen []string
		pass := 0
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			ua := req.Header.Get("User-Agent")
			seen = append(seen, ua)
			if strings.Contains(strings.ToLower(ua), "grok2api") {
				t.Fatalf("User-Agent leaked grok2api identifier: %q", ua)
			}
			if pass == 0 {
				switch req.URL.String() {
				case DefaultPrimaryURL:
					return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("down")), Header: make(http.Header)}, nil
				case DefaultGCSURL:
					return &http.Response{StatusCode: http.StatusBadGateway, Body: io.NopCloser(strings.NewReader("down")), Header: make(http.Header)}, nil
				case DefaultNPMURL:
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"latest":"1.0.104"}`)), Header: make(http.Header)}, nil
				}
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("1.0.104")), Header: make(http.Header)}, nil
		})}

		checker := NewService(settingsSvc, WithHTTPClient(client))
		result, err := checker.CheckAndAutoSync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !result.Applied || len(seen) != 3 {
			t.Fatalf("first sync result=%#v seen=%v", result, seen)
		}
		for i, ua := range seen {
			if ua != "grok-shell/1.0.88 (darwin; arm64)" {
				t.Fatalf("pass 0 request %d UA = %q, want %q", i, ua, "grok-shell/1.0.88 (darwin; arm64)")
			}
		}

		pass = 1
		seen = nil
		checker.Check(context.Background())
		if len(seen) != 1 || seen[0] != "grok-shell/1.0.104 (darwin; arm64)" {
			t.Fatalf("pass 1 seen UAs = %v, want [grok-shell/1.0.104 (darwin; arm64)]", seen)
		}
	})

	t.Run("empty_ua_falls_back_to_current_client_version", func(t *testing.T) {
		var gotUA string
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			gotUA = req.Header.Get("User-Agent")
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("1.0.104")), Header: make(http.Header)}, nil
		})}
		checker := NewService(settingsStoreStub{pb: settingsapp.ProviderBuildConfig{ClientVersion: "1.0.77"}}, WithHTTPClient(client))
		checker.Check(context.Background())
		if gotUA != "grok-shell/1.0.77 (linux; x86_64)" {
			t.Fatalf("User-Agent = %q, want %q", gotUA, "grok-shell/1.0.77 (linux; x86_64)")
		}
	})

	t.Run("empty_ua_and_version_falls_back_to_recommended_default", func(t *testing.T) {
		var gotUA string
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			gotUA = req.Header.Get("User-Agent")
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("1.0.104")), Header: make(http.Header)}, nil
		})}
		checker := NewService(settingsStoreStub{}, WithHTTPClient(client))
		checker.Check(context.Background())
		wantUA := DefaultUserAgent(config.RecommendedBuildClientVersion)
		if gotUA != wantUA || strings.Contains(strings.ToLower(gotUA), "grok2api") {
			t.Fatalf("User-Agent = %q, want %q", gotUA, wantUA)
		}
	})

	t.Run("explicit_with_user_agent_override_applies", func(t *testing.T) {
		var gotUA string
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			gotUA = req.Header.Get("User-Agent")
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("1.0.104")), Header: make(http.Header)}, nil
		})}
		checker := NewService(nil, WithHTTPClient(client), WithUserAgent("grok-shell/1.0.99 (linux; arm64)"))
		checker.Check(context.Background())
		if gotUA != "grok-shell/1.0.99 (linux; arm64)" {
			t.Fatalf("User-Agent = %q, want %q", gotUA, "grok-shell/1.0.99 (linux; arm64)")
		}
	})
}
