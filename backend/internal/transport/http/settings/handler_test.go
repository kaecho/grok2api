package settings

import (
	"bytes"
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
	"testing"
	"time"

	buildversioncheckapp "github.com/chenyme/grok2api/backend/internal/application/buildversioncheck"
	settingsapp "github.com/chenyme/grok2api/backend/internal/application/settings"
	settingsdomain "github.com/chenyme/grok2api/backend/internal/domain/settings"
	"github.com/chenyme/grok2api/backend/internal/infra/config"
	"github.com/chenyme/grok2api/backend/internal/repository"
	"github.com/gin-gonic/gin"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

type settingsRepoStub struct {
	value     settingsdomain.Config
	updatedAt time.Time
	revision  uint64
	found     bool
}

func (r *settingsRepoStub) Get(context.Context) (settingsdomain.Config, time.Time, uint64, bool, error) {
	return r.value, r.updatedAt, r.revision, r.found, nil
}

func (r *settingsRepoStub) Save(_ context.Context, value settingsdomain.Config, expectedRevision uint64) (time.Time, uint64, error) {
	if expectedRevision != r.revision {
		return time.Time{}, 0, repository.ErrConflict
	}
	r.value = value
	r.updatedAt = time.Now().UTC()
	r.revision++
	r.found = true
	return r.updatedAt, r.revision, nil
}

func testHandlerConfig(t *testing.T) config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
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

func newTestSettingsRouter(t *testing.T, cfg config.Config, transport http.RoundTripper) (*gin.Engine, *settingsapp.Service, *config.Config) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	repo := &settingsRepoStub{}
	var applied config.Config
	settingsSvc := settingsapp.NewService(cfg, time.Time{}, 0, repo, nil, func(next config.Config) {
		applied = next
	})
	now := time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)
	buildCheck := buildversioncheckapp.NewService(
		settingsSvc,
		buildversioncheckapp.WithHTTPClient(&http.Client{Transport: transport}),
		buildversioncheckapp.WithNow(func() time.Time { return now }),
	)
	router := gin.New()
	group := router.Group("/api/admin/v1")
	NewHandler(settingsSvc, buildCheck).Register(group)
	return router, settingsSvc, &applied
}

func TestGetAndPutSettingsExposeAutoSyncAndUpstreamProviderBuild(t *testing.T) {
	cfg := testHandlerConfig(t)
	router, _, applied := newTestSettingsRouter(t, cfg, roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("1.0.104")), Header: make(http.Header)}, nil
	}))

	// Initial GET exposes autoSyncClientVersion=true, recommendedProviderBuild=1.0.60, upstreamProviderBuild=idle.
	getRec := httptest.NewRecorder()
	router.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/api/admin/v1/settings", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	var getEnv struct {
		Data settingsResponse `json:"data"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &getEnv); err != nil {
		t.Fatal(err)
	}
	if getEnv.Data.Config.ProviderBuild.AutoSyncClientVersion == nil || !*getEnv.Data.Config.ProviderBuild.AutoSyncClientVersion {
		t.Fatalf("autoSyncClientVersion = %v, want true", getEnv.Data.Config.ProviderBuild.AutoSyncClientVersion)
	}
	if getEnv.Data.RecommendedProviderBuild.ClientVersion != config.RecommendedBuildClientVersion {
		t.Fatalf("recommended = %#v", getEnv.Data.RecommendedProviderBuild)
	}
	if getEnv.Data.UpstreamProviderBuild == nil || getEnv.Data.UpstreamProviderBuild.Status != "idle" {
		t.Fatalf("upstream = %#v", getEnv.Data.UpstreamProviderBuild)
	}

	// PUT updates autoSyncClientVersion to false.
	falseVal := false
	putPayload := updateRequest{Revision: getEnv.Data.Revision, Config: getEnv.Data.Config}
	putPayload.Config.ProviderBuild.AutoSyncClientVersion = &falseVal
	body, err := json.Marshal(putPayload)
	if err != nil {
		t.Fatal(err)
	}
	putRec := httptest.NewRecorder()
	putReq := httptest.NewRequest(http.MethodPut, "/api/admin/v1/settings", bytes.NewReader(body))
	putReq.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", putRec.Code, putRec.Body.String())
	}
	var putEnv struct {
		Data settingsResponse `json:"data"`
	}
	if err := json.Unmarshal(putRec.Body.Bytes(), &putEnv); err != nil {
		t.Fatal(err)
	}
	if putEnv.Data.Config.ProviderBuild.AutoSyncClientVersion == nil || *putEnv.Data.Config.ProviderBuild.AutoSyncClientVersion {
		t.Fatalf("PUT response autoSyncClientVersion = %v, want false", putEnv.Data.Config.ProviderBuild.AutoSyncClientVersion)
	}
	if applied.Provider.Build.AutoSyncClientVersion {
		t.Fatal("applied config should have AutoSyncClientVersion=false")
	}
	if putEnv.Data.UpstreamProviderBuild == nil || putEnv.Data.UpstreamProviderBuild.Status != "idle" {
		t.Fatalf("PUT response missing upstreamProviderBuild: %#v", putEnv.Data.UpstreamProviderBuild)
	}

	// Legacy PUT omitting autoSyncClientVersion preserves false.
	legacyPayload := updateRequest{Revision: putEnv.Data.Revision, Config: putEnv.Data.Config}
	legacyPayload.Config.ProviderBuild.AutoSyncClientVersion = nil
	legacyBody, err := json.Marshal(legacyPayload)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(legacyBody), "autoSyncClientVersion") {
		t.Fatalf("expected legacy payload to omit autoSyncClientVersion: %s", legacyBody)
	}
	legacyRec := httptest.NewRecorder()
	legacyReq := httptest.NewRequest(http.MethodPut, "/api/admin/v1/settings", bytes.NewReader(legacyBody))
	legacyReq.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(legacyRec, legacyReq)
	if legacyRec.Code != http.StatusOK {
		t.Fatalf("legacy PUT status=%d body=%s", legacyRec.Code, legacyRec.Body.String())
	}
	var legacyEnv struct {
		Data settingsResponse `json:"data"`
	}
	if err := json.Unmarshal(legacyRec.Body.Bytes(), &legacyEnv); err != nil {
		t.Fatal(err)
	}
	if legacyEnv.Data.Config.ProviderBuild.AutoSyncClientVersion == nil || *legacyEnv.Data.Config.ProviderBuild.AutoSyncClientVersion {
		t.Fatal("legacy PUT omitting autoSyncClientVersion overwrote explicit false")
	}
}

func TestPostCheckProviderBuildAutoSyncAndExplicitApply(t *testing.T) {
	t.Run("empty_body_auto_syncs_when_enabled", func(t *testing.T) {
		cfg := testHandlerConfig(t)
		cfg.Provider.Build.ClientVersion = "1.0.60"
		cfg.Provider.Build.UserAgent = "grok-shell/1.0.60 (linux; x86_64)"
		cfg.Provider.Build.AutoSyncClientVersion = true

		router, settingsSvc, applied := newTestSettingsRouter(t, cfg, roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("1.0.104")), Header: make(http.Header)}, nil
		}))

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/admin/v1/settings/provider-build/check", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var env struct {
			Data checkProviderBuildResponse `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatal(err)
		}
		if !env.Data.Applied {
			t.Fatalf("expected applied=true, got %#v", env.Data)
		}
		if env.Data.UpstreamProviderBuild.Status != "ok" || env.Data.UpstreamProviderBuild.ClientVersion != "1.0.104" || env.Data.UpstreamProviderBuild.Source != "x.ai/cli/stable" {
			t.Fatalf("upstream = %#v", env.Data.UpstreamProviderBuild)
		}
		if env.Data.ProviderBuild.ClientVersion != "1.0.104" || env.Data.ProviderBuild.UserAgent != "grok-shell/1.0.104 (linux; x86_64)" || env.Data.ProviderBuild.AutoSyncClientVersion == nil || !*env.Data.ProviderBuild.AutoSyncClientVersion {
			t.Fatalf("providerBuild = %#v", env.Data.ProviderBuild)
		}
		if applied.Provider.Build.ClientVersion != "1.0.104" || settingsSvc.Get().Config.ProviderBuild.ClientVersion != "1.0.104" {
			t.Fatalf("settings were not hot-reloaded: applied=%q current=%q", applied.Provider.Build.ClientVersion, settingsSvc.Get().Config.ProviderBuild.ClientVersion)
		}
	})

	t.Run("apply_false_vs_apply_true_when_auto_sync_disabled", func(t *testing.T) {
		cfg := testHandlerConfig(t)
		cfg.Provider.Build.ClientVersion = "1.0.60"
		cfg.Provider.Build.UserAgent = "grok-shell/1.0.60 (darwin; arm64)"
		cfg.Provider.Build.AutoSyncClientVersion = false

		router, settingsSvc, _ := newTestSettingsRouter(t, cfg, roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("1.0.104")), Header: make(http.Header)}, nil
		}))

		// Check without apply does not mutate settings.
		rec1 := httptest.NewRecorder()
		req1 := httptest.NewRequest(http.MethodPost, "/api/admin/v1/settings/provider-build/check", strings.NewReader(`{"apply":false}`))
		req1.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec1.Code, rec1.Body.String())
		}
		var env1 struct {
			Data checkProviderBuildResponse `json:"data"`
		}
		if err := json.Unmarshal(rec1.Body.Bytes(), &env1); err != nil {
			t.Fatal(err)
		}
		if env1.Data.Applied || env1.Data.ProviderBuild.ClientVersion != "1.0.60" || env1.Data.UpstreamProviderBuild.ClientVersion != "1.0.104" {
			t.Fatalf("check only response = %#v", env1.Data)
		}

		// Explicit apply=true persists and preserves darwin platform suffix.
		rec2 := httptest.NewRecorder()
		req2 := httptest.NewRequest(http.MethodPost, "/api/admin/v1/settings/provider-build/check", strings.NewReader(`{"apply":true}`))
		req2.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec2.Code, rec2.Body.String())
		}
		var env2 struct {
			Data checkProviderBuildResponse `json:"data"`
		}
		if err := json.Unmarshal(rec2.Body.Bytes(), &env2); err != nil {
			t.Fatal(err)
		}
		if !env2.Data.Applied || env2.Data.ProviderBuild.ClientVersion != "1.0.104" || env2.Data.ProviderBuild.UserAgent != "grok-shell/1.0.104 (darwin; arm64)" {
			t.Fatalf("explicit apply response = %#v", env2.Data)
		}
		if settingsSvc.Get().Config.ProviderBuild.ClientVersion != "1.0.104" {
			t.Fatalf("settings not persisted")
		}
	})

	t.Run("upstream_error_returns_200_with_error_status", func(t *testing.T) {
		cfg := testHandlerConfig(t)
		router, _, _ := newTestSettingsRouter(t, cfg, roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("dial timeout")
		}))

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/admin/v1/settings/provider-build/check", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var env struct {
			Data checkProviderBuildResponse `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatal(err)
		}
		if env.Data.Applied || env.Data.UpstreamProviderBuild.Status != "error" || env.Data.UpstreamProviderBuild.Error == "" {
			t.Fatalf("error response = %#v", env.Data)
		}
		if env.Data.ProviderBuild.ClientVersion != config.RecommendedBuildClientVersion {
			t.Fatalf("providerBuild changed on error = %#v", env.Data.ProviderBuild)
		}
	})

	t.Run("invalid_json_returns_400", func(t *testing.T) {
		cfg := testHandlerConfig(t)
		router, _, _ := newTestSettingsRouter(t, cfg, roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("1.0.104")), Header: make(http.Header)}, nil
		}))

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/admin/v1/settings/provider-build/check", strings.NewReader("{bad"))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s, want 400", rec.Code, rec.Body.String())
		}
	})
}
