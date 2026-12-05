package relational

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	settingsdomain "github.com/chenyme/grok2api/backend/internal/domain/settings"
	"github.com/chenyme/grok2api/backend/internal/infra/security"
	repositorypkg "github.com/chenyme/grok2api/backend/internal/repository"
)

func TestRuntimeSettingsRepositoryRoundTrip(t *testing.T) {
	ctx := context.Background()
	database, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "settings.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.InitializeSchema(ctx); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewCipher("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err != nil {
		t.Fatal(err)
	}
	repository := NewRuntimeSettingsRepository(database, cipher)
	if _, _, _, found, err := repository.Get(ctx); err != nil || found {
		t.Fatalf("initial get found = %v, err = %v", found, err)
	}
	settings := settingsdomain.Config{
		Server:      settingsdomain.ServerConfig{MaxConcurrentRequests: 2048},
		ProviderWeb: settingsdomain.ProviderWebConfig{StatsigManualValue: "sensitive-statsig-value"},
		Media: settingsdomain.MediaConfig{
			MaxImageBytes: 16 << 20, MaxTotalBytes: 1 << 30, CleanupThresholdPercent: 80,
			CleanupInterval: 10 * time.Minute,
		},
		Routing: settingsdomain.RoutingConfig{StickyTTL: time.Hour, MaxAttempts: 3, PreferFreeBuild: true},
	}
	updatedAt, revision, err := repository.Save(ctx, settings, 0)
	if err != nil {
		t.Fatal(err)
	}
	value, storedUpdatedAt, storedRevision, found, err := repository.Get(ctx)
	if err != nil || !found {
		t.Fatalf("saved get found = %v, err = %v", found, err)
	}
	if value.Server != settings.Server || value.Routing != settings.Routing || value.Media != settings.Media || !storedUpdatedAt.Equal(updatedAt) || revision != 1 || storedRevision != revision {
		t.Fatalf("saved value = %#v", value)
	}
	if value.ProviderWeb.StatsigManualValue != settings.ProviderWeb.StatsigManualValue {
		t.Fatalf("Statsig manual value = %q", value.ProviderWeb.StatsigManualValue)
	}
	var row runtimeSettingsModel
	if err := database.db.WithContext(ctx).Where("key = ?", runtimeSettingsKey).First(&row).Error; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(row.ValueJSON, settings.ProviderWeb.StatsigManualValue) {
		t.Fatalf("Statsig manual value was stored in plaintext: %s", row.ValueJSON)
	}
	if strings.Contains(row.ValueJSON, `"version"`) {
		t.Fatalf("runtime settings contain version metadata: %s", row.ValueJSON)
	}
	if _, _, err := repository.Save(ctx, settings, 0); !errors.Is(err, repositorypkg.ErrConflict) {
		t.Fatalf("stale repository revision error = %v", err)
	}
}

func TestRuntimeSettingsRepositoryAutoSyncClientVersionLegacyVsExplicitFalse(t *testing.T) {
	ctx := context.Background()
	database, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "settings-autosync.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.InitializeSchema(ctx); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewCipher("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err != nil {
		t.Fatal(err)
	}
	repo := NewRuntimeSettingsRepository(database, cipher)

	// Legacy persisted row omitting autoSyncClientVersion unmarshals with nil pointer so defaults apply.
	legacyJSON := `{"config":{"ProviderBuild":{"BaseURL":"https://cli-chat-proxy.grok.com/v1","ClientVersion":"1.0.60","UserAgent":"grok-shell/1.0.60 (linux; x86_64)"}}}`
	if err := database.db.WithContext(ctx).Create(&runtimeSettingsModel{
		Key: runtimeSettingsKey, ValueJSON: legacyJSON, Revision: 1, UpdatedAt: time.Now().UTC(),
	}).Error; err != nil {
		t.Fatal(err)
	}
	legacyValue, _, _, found, err := repo.Get(ctx)
	if err != nil || !found {
		t.Fatalf("legacy get found=%v err=%v", found, err)
	}
	if legacyValue.ProviderBuild.AutoSyncClientVersion != nil {
		t.Fatalf("legacy row omitting autoSyncClientVersion should yield nil pointer, got %v", *legacyValue.ProviderBuild.AutoSyncClientVersion)
	}

	// Explicit false persists as "autoSyncClientVersion":false and round-trips as non-nil false.
	explicitFalse := false
	legacyValue.ProviderBuild.AutoSyncClientVersion = &explicitFalse
	if _, _, err := repo.Save(ctx, legacyValue, 1); err != nil {
		t.Fatal(err)
	}
	var row runtimeSettingsModel
	if err := database.db.WithContext(ctx).Where("key = ?", runtimeSettingsKey).First(&row).Error; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(row.ValueJSON, `"autoSyncClientVersion":false`) {
		t.Fatalf("saved JSON missing explicit false autoSyncClientVersion: %s", row.ValueJSON)
	}
	reloaded, _, _, found, err := repo.Get(ctx)
	if err != nil || !found {
		t.Fatalf("reloaded get found=%v err=%v", found, err)
	}
	if reloaded.ProviderBuild.AutoSyncClientVersion == nil || *reloaded.ProviderBuild.AutoSyncClientVersion {
		t.Fatalf("explicit false autoSyncClientVersion was lost on round-trip: %#v", reloaded.ProviderBuild.AutoSyncClientVersion)
	}
}
