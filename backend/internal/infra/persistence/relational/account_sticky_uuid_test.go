package relational

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chenyme/grok2api/backend/internal/domain/account"
	"github.com/chenyme/grok2api/backend/internal/domain/egress"
	"github.com/chenyme/grok2api/backend/internal/repository"
	"github.com/google/uuid"
)

type legacyEgressNodeWithoutProxyMode struct {
	ID                uint64    `gorm:"primaryKey;autoIncrement"`
	Name              string    `gorm:"size:160;not null;uniqueIndex"`
	Scope             string    `gorm:"size:32;not null"`
	Enabled           bool      `gorm:"not null;default:true"`
	ProxyPool         bool      `gorm:"not null;default:false"`
	EncryptedProxyURL string    `gorm:"type:text;not null;default:''"`
	Health            float64   `gorm:"not null;default:1"`
	CreatedAt         time.Time `gorm:"not null"`
	UpdatedAt         time.Time `gorm:"not null"`
}

func (legacyEgressNodeWithoutProxyMode) TableName() string { return "egress_nodes" }

type legacyAccountWithoutStickyUUID struct {
	ID               uint64    `gorm:"primaryKey;autoIncrement"`
	IdentityKey      string    `gorm:"size:64;uniqueIndex;not null"`
	Provider         string    `gorm:"size:32;not null"`
	Name             string    `gorm:"size:160;not null"`
	SourceKey        string    `gorm:"size:512;not null"`
	Enabled          bool      `gorm:"not null"`
	AuthStatus       string    `gorm:"size:32;not null"`
	Priority         int       `gorm:"not null;default:1"`
	MaxConcurrent    int       `gorm:"not null;default:8"`
	MinimumRemaining float64   `gorm:"not null"`
	FailureCount     int       `gorm:"not null"`
	CreatedAt        time.Time `gorm:"not null"`
	UpdatedAt        time.Time `gorm:"not null"`
}

func (legacyAccountWithoutStickyUUID) TableName() string { return "provider_accounts" }

func TestInitializeSchemaMigratesProxyModeAndStickyProxyUUID(t *testing.T) {
	ctx := context.Background()
	db, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "legacy-upgrade.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Now().UTC()
	if err := db.db.WithContext(ctx).AutoMigrate(&legacyEgressNodeWithoutProxyMode{}, &legacyAccountWithoutStickyUUID{}); err != nil {
		t.Fatal(err)
	}
	if err := db.db.WithContext(ctx).Create(&legacyEgressNodeWithoutProxyMode{
		Name: "std-node", Scope: string(egress.ScopeWeb), Enabled: true, ProxyPool: false, Health: 1, CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.db.WithContext(ctx).Create(&legacyEgressNodeWithoutProxyMode{
		Name: "pool-node", Scope: string(egress.ScopeBuild), Enabled: true, ProxyPool: true, Health: 1, CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.db.WithContext(ctx).Create(&legacyAccountWithoutStickyUUID{
		Provider: string(account.ProviderWeb), IdentityKey: strings.Repeat("a", 64), Name: "legacy-acc", SourceKey: "legacy-acc",
		Enabled: true, AuthStatus: string(account.AuthStatusActive), Priority: 1, MaxConcurrent: 1, CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatal(err)
	}

	if err := db.InitializeSchema(ctx); err != nil {
		t.Fatalf("InitializeSchema failed: %v", err)
	}
	if err := db.InitializeSchema(ctx); err != nil {
		t.Fatalf("repeated InitializeSchema failed: %v", err)
	}

	egressRepo := NewEgressRepository(db)
	nodes, err := egressRepo.ListEgressNodes(ctx, "", repository.SortQuery{})
	if err != nil {
		t.Fatal(err)
	}
	byName := make(map[string]egress.Node, len(nodes))
	for _, n := range nodes {
		byName[n.Name] = n
	}
	if byName["std-node"].ProxyMode != egress.ProxyModeStandard || byName["std-node"].ProxyPool {
		t.Fatalf("std-node migrated = %+v", byName["std-node"])
	}
	if byName["pool-node"].ProxyMode != egress.ProxyModePool || !byName["pool-node"].ProxyPool {
		t.Fatalf("pool-node migrated = %+v", byName["pool-node"])
	}

	accountRepo := NewAccountRepository(db)
	backfilled, err := accountRepo.EnsureAllStickyProxyUUIDs(ctx)
	if err != nil {
		t.Fatalf("EnsureAllStickyProxyUUIDs after migration failed: %v", err)
	}
	if backfilled != 1 {
		t.Fatalf("backfilled = %d, want 1", backfilled)
	}
}

func TestAccountStickyProxyUUIDLifecycle(t *testing.T) {
	ctx := context.Background()
	db, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "sticky-uuid-lifecycle.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.InitializeSchema(ctx); err != nil {
		t.Fatal(err)
	}

	accountRepo := NewAccountRepository(db)
	egressRepo := NewEgressRepository(db)

	var invalidations []repository.InvalidationEvent
	var invMu sync.Mutex
	accountRepo.SetInvalidationObserver(func(_ context.Context, event repository.InvalidationEvent) {
		invMu.Lock()
		invalidations = append(invalidations, event)
		invMu.Unlock()
	})

	// 1. No enabled ipv6_sticky node -> new accounts do NOT auto-assign sticky UUID.
	b1, _, err := accountRepo.UpsertByIdentity(ctx, account.Credential{
		Provider: account.ProviderBuild, Name: "build-1", SourceKey: "build-1", EncryptedAccessToken: "tok-b1", Enabled: true, AuthStatus: account.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	w1, _, err := accountRepo.UpsertByIdentity(ctx, account.Credential{
		Provider: account.ProviderWeb, Name: "web-1", SourceKey: "web-1", EncryptedAccessToken: "tok-w1", Enabled: true, AuthStatus: account.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	c1, _, err := accountRepo.UpsertByIdentity(ctx, account.Credential{
		Provider: account.ProviderConsole, Name: "console-1", SourceKey: "console-1", EncryptedAccessToken: "tok-c1", Enabled: true, AuthStatus: account.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	if b1.StickyProxyUUID != "" || w1.StickyProxyUUID != "" || c1.StickyProxyUUID != "" {
		t.Fatalf("unexpected auto UUID before ipv6_sticky enabled: %q %q %q", b1.StickyProxyUUID, w1.StickyProxyUUID, c1.StickyProxyUUID)
	}
	if has, err := egressRepo.HasEnabledIPv6StickyNode(ctx); err != nil || has {
		t.Fatalf("HasEnabledIPv6StickyNode = %v, %v, want false, nil", has, err)
	}
	for _, p := range account.Providers() {
		if has, err := egressRepo.HasEnabledIPv6StickyNodeForProvider(ctx, p); err != nil || has {
			t.Fatalf("HasEnabledIPv6StickyNodeForProvider(%s) = %v, %v, want false, nil", p, has, err)
		}
	}

	// 2. Empty provider slices are no-ops; scoped EnsureProvidersStickyProxyUUIDs
	// only backfills the requested provider pool and leaves other pools empty.
	if updatedEmpty, err := accountRepo.EnsureProvidersStickyProxyUUIDs(ctx); err != nil || updatedEmpty != 0 {
		t.Fatalf("EnsureProvidersStickyProxyUUIDs() = %d, %v, want 0, nil", updatedEmpty, err)
	}
	if clearedEmpty, err := accountRepo.ClearProvidersStickyProxyUUIDs(ctx); err != nil || clearedEmpty != 0 {
		t.Fatalf("ClearProvidersStickyProxyUUIDs() = %d, %v, want 0, nil", clearedEmpty, err)
	}

	invMu.Lock()
	invalidations = nil
	invMu.Unlock()

	updatedBuild, err := accountRepo.EnsureProvidersStickyProxyUUIDs(ctx, account.ProviderBuild)
	if err != nil || updatedBuild != 1 {
		t.Fatalf("EnsureProvidersStickyProxyUUIDs(Build) = %d, %v, want 1, nil", updatedBuild, err)
	}
	b1AfterScoped, err := accountRepo.Get(ctx, b1.ID)
	if err != nil {
		t.Fatal(err)
	}
	w1AfterScoped, err := accountRepo.Get(ctx, w1.ID)
	if err != nil {
		t.Fatal(err)
	}
	c1AfterScoped, err := accountRepo.Get(ctx, c1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, parseErr := uuid.Parse(b1AfterScoped.StickyProxyUUID); parseErr != nil {
		t.Fatalf("build account sticky UUID invalid: %q (%v)", b1AfterScoped.StickyProxyUUID, parseErr)
	}
	if w1AfterScoped.StickyProxyUUID != "" || c1AfterScoped.StickyProxyUUID != "" {
		t.Fatalf("scoped Build backfill leaked to other pools: web=%q console=%q", w1AfterScoped.StickyProxyUUID, c1AfterScoped.StickyProxyUUID)
	}
	invMu.Lock()
	buildInvalidations := append([]repository.InvalidationEvent(nil), invalidations...)
	invalidations = nil
	invMu.Unlock()
	if len(buildInvalidations) != 1 || buildInvalidations[0].Provider != account.ProviderBuild || buildInvalidations[0].Kind != repository.InvalidationAccountStateChanged {
		t.Fatalf("scoped Build invalidations = %+v, want single ProviderBuild event", buildInvalidations)
	}

	// EnsureAllStickyProxyUUIDs backfills the remaining 2 pools idempotently.
	updated, err := accountRepo.EnsureAllStickyProxyUUIDs(ctx)
	if err != nil || updated != 2 {
		t.Fatalf("EnsureAllStickyProxyUUIDs = %d, %v, want 2, nil", updated, err)
	}
	updatedAgain, err := accountRepo.EnsureAllStickyProxyUUIDs(ctx)
	if err != nil || updatedAgain != 0 {
		t.Fatalf("second EnsureAllStickyProxyUUIDs = %d, %v, want 0, nil", updatedAgain, err)
	}
	seen := make(map[string]struct{}, 3)
	for _, id := range []uint64{b1.ID, w1.ID, c1.ID} {
		loaded, getErr := accountRepo.Get(ctx, id)
		if getErr != nil {
			t.Fatal(getErr)
		}
		if _, parseErr := uuid.Parse(loaded.StickyProxyUUID); parseErr != nil {
			t.Fatalf("account %d sticky UUID %q is not valid UUID: %v", id, loaded.StickyProxyUUID, parseErr)
		}
		if _, dup := seen[loaded.StickyProxyUUID]; dup {
			t.Fatalf("duplicate sticky UUID %q", loaded.StickyProxyUUID)
		}
		seen[loaded.StickyProxyUUID] = struct{}{}
	}
	invMu.Lock()
	invalidationCount := len(invalidations)
	invalidations = nil
	invMu.Unlock()
	if invalidationCount == 0 {
		t.Fatal("expected InvalidationAccountStateChanged events after EnsureAllStickyProxyUUIDs")
	}

	// ClearProvidersStickyProxyUUIDs clears only the requested provider and emits invalidation.
	clearedConsole, err := accountRepo.ClearProvidersStickyProxyUUIDs(ctx, account.ProviderConsole)
	if err != nil || clearedConsole != 1 {
		t.Fatalf("ClearProvidersStickyProxyUUIDs(Console) = %d, %v, want 1, nil", clearedConsole, err)
	}
	clearedConsoleAgain, err := accountRepo.ClearProvidersStickyProxyUUIDs(ctx, account.ProviderConsole)
	if err != nil || clearedConsoleAgain != 0 {
		t.Fatalf("second ClearProvidersStickyProxyUUIDs(Console) = %d, %v, want 0, nil", clearedConsoleAgain, err)
	}
	c1AfterClear, err := accountRepo.Get(ctx, c1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if c1AfterClear.StickyProxyUUID != "" {
		t.Fatalf("Console UUID not cleared: %q", c1AfterClear.StickyProxyUUID)
	}
	b1AfterClear, err := accountRepo.Get(ctx, b1.ID)
	if err != nil {
		t.Fatal(err)
	}
	w1AfterClear, err := accountRepo.Get(ctx, w1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if b1AfterClear.StickyProxyUUID == "" || w1AfterClear.StickyProxyUUID == "" {
		t.Fatalf("ClearProvidersStickyProxyUUIDs(Console) touched other pools: build=%q web=%q", b1AfterClear.StickyProxyUUID, w1AfterClear.StickyProxyUUID)
	}
	invMu.Lock()
	consoleClearInvalidations := append([]repository.InvalidationEvent(nil), invalidations...)
	invMu.Unlock()
	if len(consoleClearInvalidations) != 1 || consoleClearInvalidations[0].Provider != account.ProviderConsole || consoleClearInvalidations[0].Kind != repository.InvalidationAccountStateChanged {
		t.Fatalf("Console clear invalidations = %+v, want single ProviderConsole event", consoleClearInvalidations)
	}

	// 3. Create enabled ipv6_sticky node on ScopeWeb -> ONLY ProviderWeb accounts auto-get UUID.
	webStickyNode, err := egressRepo.CreateEgressNode(ctx, egress.Node{
		Name: "sticky-node", Scope: egress.ScopeWeb, Enabled: true, ProxyMode: egress.ProxyModeIPv6Sticky,
		EncryptedProxyURL: "enc-socks5",
	})
	if err != nil {
		t.Fatal(err)
	}
	disabledBuildStickyNode, err := egressRepo.CreateEgressNode(ctx, egress.Node{
		Name: "disabled-build-sticky", Scope: egress.ScopeBuild, Enabled: false, ProxyMode: egress.ProxyModeIPv6Sticky,
		EncryptedProxyURL: "enc-socks5",
	})
	if err != nil {
		t.Fatal(err)
	}
	if has, err := egressRepo.HasEnabledIPv6StickyNode(ctx); err != nil || !has {
		t.Fatalf("HasEnabledIPv6StickyNode = %v, %v, want true, nil", has, err)
	}
	if has, err := egressRepo.HasEnabledIPv6StickyNodeForProvider(ctx, account.ProviderWeb); err != nil || !has {
		t.Fatalf("HasEnabledIPv6StickyNodeForProvider(Web) = %v, %v, want true, nil", has, err)
	}
	if has, err := egressRepo.HasEnabledIPv6StickyNodeForProvider(ctx, account.ProviderBuild); err != nil || has {
		t.Fatalf("HasEnabledIPv6StickyNodeForProvider(Build) = %v, %v, want false, nil", has, err)
	}
	if has, err := egressRepo.HasEnabledIPv6StickyNodeForProvider(ctx, account.ProviderConsole); err != nil || has {
		t.Fatalf("HasEnabledIPv6StickyNodeForProvider(Console) = %v, %v, want false, nil", has, err)
	}
	enabledScopes, allScopes, err := egressRepo.ListIPv6StickyNodeScopes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(enabledScopes, []egress.Scope{egress.ScopeWeb}) {
		t.Fatalf("enabledScopes = %v, want [grok_web]", enabledScopes)
	}
	if len(allScopes) != 2 || !slices.Contains(allScopes, egress.ScopeWeb) || !slices.Contains(allScopes, egress.ScopeBuild) {
		t.Fatalf("allScopes = %v, want grok_web and grok_build", allScopes)
	}
	enabledByIDs, err := egressRepo.ListIPv6StickyNodeScopesByIDs(ctx, []uint64{webStickyNode.ID, disabledBuildStickyNode.ID}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(enabledByIDs, []egress.Scope{egress.ScopeWeb}) {
		t.Fatalf("enabledByIDs = %v, want [grok_web]", enabledByIDs)
	}
	allByIDs, err := egressRepo.ListIPv6StickyNodeScopesByIDs(ctx, []uint64{webStickyNode.ID, disabledBuildStickyNode.ID}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(allByIDs) != 2 || !slices.Contains(allByIDs, egress.ScopeWeb) || !slices.Contains(allByIDs, egress.ScopeBuild) {
		t.Fatalf("allByIDs = %v, want grok_web and grok_build", allByIDs)
	}

	w2, _, err := accountRepo.UpsertByIdentity(ctx, account.Credential{
		Provider: account.ProviderWeb, Name: "web-2", SourceKey: "web-2", EncryptedAccessToken: "tok-w2", Enabled: true, AuthStatus: account.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(w2.StickyProxyUUID); err != nil {
		t.Fatalf("auto-assigned UUID on UpsertByIdentity invalid: %q (%v)", w2.StickyProxyUUID, err)
	}
	c2, _, err := accountRepo.UpsertByIdentity(ctx, account.Credential{
		Provider: account.ProviderConsole, Name: "console-2", SourceKey: "console-2", EncryptedAccessToken: "tok-c2", Enabled: true, AuthStatus: account.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	if c2.StickyProxyUUID != "" {
		t.Fatalf("Console UpsertByIdentity unexpectedly auto-assigned UUID %q while only Web has ipv6_sticky", c2.StickyProxyUUID)
	}
	b2, _, err := accountRepo.UpsertByIdentity(ctx, account.Credential{
		Provider: account.ProviderBuild, Name: "build-2", SourceKey: "build-2", EncryptedAccessToken: "tok-b2", Enabled: true, AuthStatus: account.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	if b2.StickyProxyUUID != "" {
		t.Fatalf("Build UpsertByIdentity unexpectedly auto-assigned UUID %q while Build ipv6_sticky is disabled", b2.StickyProxyUUID)
	}

	// Re-importing web-2 preserves its existing UUID.
	w2Reimported, _, err := accountRepo.UpsertByIdentity(ctx, account.Credential{
		Provider: account.ProviderWeb, Name: "web-2-renamed", SourceKey: "web-2", EncryptedAccessToken: "tok-w2-new", Enabled: true, AuthStatus: account.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	if w2Reimported.StickyProxyUUID != w2.StickyProxyUUID {
		t.Fatalf("re-import changed UUID from %q to %q", w2.StickyProxyUUID, w2Reimported.StickyProxyUUID)
	}

	// UpsertManyByIdentity auto-assigns UUIDs only for providers with enabled ipv6_sticky and preserves existing ones.
	manyResults, err := accountRepo.UpsertManyByIdentity(ctx, []account.Credential{
		{Provider: account.ProviderWeb, Name: "web-3", SourceKey: "web-3", EncryptedAccessToken: "tok-w3", Enabled: true, AuthStatus: account.AuthStatusActive},
		{Provider: account.ProviderWeb, Name: "web-2-batch", SourceKey: "web-2", EncryptedAccessToken: "tok-w2-batch", Enabled: true, AuthStatus: account.AuthStatusActive},
		{Provider: account.ProviderConsole, Name: "console-3", SourceKey: "console-3", EncryptedAccessToken: "tok-c3", Enabled: true, AuthStatus: account.AuthStatusActive},
		{Provider: account.ProviderBuild, Name: "build-3", SourceKey: "build-3", EncryptedAccessToken: "tok-b3", Enabled: true, AuthStatus: account.AuthStatusActive},
	})
	if err != nil {
		t.Fatal(err)
	}
	w3Loaded, err := accountRepo.Get(ctx, manyResults[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	w2AfterBatch, err := accountRepo.Get(ctx, manyResults[1].ID)
	if err != nil {
		t.Fatal(err)
	}
	c3Loaded, err := accountRepo.Get(ctx, manyResults[2].ID)
	if err != nil {
		t.Fatal(err)
	}
	b3Loaded, err := accountRepo.Get(ctx, manyResults[3].ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(w3Loaded.StickyProxyUUID); err != nil {
		t.Fatalf("UpsertManyByIdentity failed to auto-assign UUID for Web: %q", w3Loaded.StickyProxyUUID)
	}
	if w2AfterBatch.StickyProxyUUID != w2.StickyProxyUUID {
		t.Fatalf("UpsertManyByIdentity overwrote existing UUID: got %q, want %q", w2AfterBatch.StickyProxyUUID, w2.StickyProxyUUID)
	}
	if c3Loaded.StickyProxyUUID != "" || b3Loaded.StickyProxyUUID != "" {
		t.Fatalf("UpsertManyByIdentity leaked UUID to non-active pools: console=%q build=%q", c3Loaded.StickyProxyUUID, b3Loaded.StickyProxyUUID)
	}

	// Enabling an asset scope node (ScopeConsoleAsset) activates ProviderConsole.
	if _, err := egressRepo.CreateEgressNode(ctx, egress.Node{
		Name: "console-asset-sticky", Scope: egress.ScopeConsoleAsset, Enabled: true, ProxyMode: egress.ProxyModeIPv6Sticky,
		EncryptedProxyURL: "enc-socks5",
	}); err != nil {
		t.Fatal(err)
	}
	if has, err := egressRepo.HasEnabledIPv6StickyNodeForProvider(ctx, account.ProviderConsole); err != nil || !has {
		t.Fatalf("HasEnabledIPv6StickyNodeForProvider(Console via ScopeConsoleAsset) = %v, %v, want true, nil", has, err)
	}

	// 4. Update preserves existing StickyProxyUUID even when caller passes empty string.
	updatedW2 := w2Reimported
	updatedW2.Name = "web-2-updated"
	updatedW2.StickyProxyUUID = ""
	savedW2, err := accountRepo.Update(ctx, updatedW2)
	if err != nil {
		t.Fatal(err)
	}
	if savedW2.StickyProxyUUID != w2.StickyProxyUUID {
		t.Fatalf("Update cleared StickyProxyUUID: got %q, want %q", savedW2.StickyProxyUUID, w2.StickyProxyUUID)
	}

	// 5. Search by sticky_proxy_uuid prefix (case-insensitive) finds the exact account.
	prefix := strings.ToUpper(w2.StickyProxyUUID[:8])
	listed, total, err := accountRepo.List(ctx, repository.AccountListQuery{
		Page: repository.PageQuery{Offset: 0, Limit: 20, Search: prefix},
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(listed) != 1 || listed[0].ID != w2.ID {
		t.Fatalf("search by UUID prefix %q returned total=%d items=%+v", prefix, total, listed)
	}

	// 6. Single rotate replaces UUID and returns previous UUID.
	prevUUID, rotated, err := accountRepo.RotateAccountStickyProxyUUID(ctx, w2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if prevUUID != w2.StickyProxyUUID || rotated.StickyProxyUUID == prevUUID {
		t.Fatalf("rotate failed: prev=%q new=%q", prevUUID, rotated.StickyProxyUUID)
	}
	if _, err := uuid.Parse(rotated.StickyProxyUUID); err != nil {
		t.Fatalf("rotated UUID invalid: %q", rotated.StickyProxyUUID)
	}

	// 7. Batch rotate rejects cross-pool IDs atomically without partial updates.
	if _, _, err := accountRepo.RotateAccountsStickyProxyUUID(ctx, account.ProviderWeb, []uint64{w1.ID, b1.ID}); !errors.Is(err, repository.ErrAccountPoolMismatch) {
		t.Fatalf("cross-pool batch rotate err = %v, want ErrAccountPoolMismatch", err)
	}
	w1AfterFailedBatch, err := accountRepo.Get(ctx, w1.ID)
	if err != nil {
		t.Fatal(err)
	}
	prevUUIDs, batchRotated, err := accountRepo.RotateAccountsStickyProxyUUID(ctx, account.ProviderWeb, []uint64{w1.ID, w2.ID})
	if err != nil {
		t.Fatal(err)
	}
	if batchRotated != 2 || len(prevUUIDs) != 2 {
		t.Fatalf("batch rotate count=%d prevUUIDs=%v, want 2", batchRotated, prevUUIDs)
	}
	w1AfterBatch, err := accountRepo.Get(ctx, w1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if w1AfterBatch.StickyProxyUUID == w1AfterFailedBatch.StickyProxyUUID {
		t.Fatalf("w1 UUID did not change after batch rotate: %q", w1AfterBatch.StickyProxyUUID)
	}
}

func TestEnsureAccountStickyProxyUUIDConcurrentConvergence(t *testing.T) {
	ctx := context.Background()
	db, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "sticky-uuid-concurrent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.InitializeSchema(ctx); err != nil {
		t.Fatal(err)
	}
	accountRepo := NewAccountRepository(db)
	created, _, err := accountRepo.UpsertByIdentity(ctx, account.Credential{
		Provider: account.ProviderWeb, Name: "race-acc", SourceKey: "race-acc", EncryptedAccessToken: "tok-race", Enabled: true, AuthStatus: account.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 10
	results := make(chan string, workers)
	errs := make(chan error, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			id, callErr := accountRepo.EnsureAccountStickyProxyUUID(ctx, created.ID)
			if callErr != nil {
				errs <- callErr
				return
			}
			results <- id
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	close(errs)

	for callErr := range errs {
		t.Fatalf("concurrent EnsureAccountStickyProxyUUID error: %v", callErr)
	}
	var first string
	for got := range results {
		if _, err := uuid.Parse(got); err != nil {
			t.Fatalf("invalid UUID %q: %v", got, err)
		}
		if first == "" {
			first = got
		} else if got != first {
			t.Fatalf("concurrent callers diverged: %q vs %q", first, got)
		}
	}
	if first == "" {
		t.Fatal("expected non-empty converged UUID")
	}
}
