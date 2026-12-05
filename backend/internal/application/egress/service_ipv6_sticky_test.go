package egress

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	accountdomain "github.com/chenyme/grok2api/backend/internal/domain/account"
	domain "github.com/chenyme/grok2api/backend/internal/domain/egress"
	"github.com/chenyme/grok2api/backend/internal/infra/persistence/relational"
	"github.com/chenyme/grok2api/backend/internal/infra/security"
	"github.com/google/uuid"
)

func newIPv6StickyTestEnv(t *testing.T) (*Service, *relational.AccountRepository, *relational.EgressRepository, *security.Cipher) {
	t.Helper()
	ctx := context.Background()
	db, err := relational.OpenSQLite(ctx, filepath.Join(t.TempDir(), "egress-ipv6-sticky.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.InitializeSchema(ctx); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewCipher("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err != nil {
		t.Fatal(err)
	}
	accounts := relational.NewAccountRepository(db)
	egressRepo := relational.NewEgressRepository(db)
	service := NewService(egressRepo, cipher, "test-ua", accounts)
	return service, accounts, egressRepo, cipher
}

func TestCreateAndUpdateIPv6StickyNodeAndBackfill(t *testing.T) {
	ctx := context.Background()
	service, accounts, _, _ := newIPv6StickyTestEnv(t)

	// Seed accounts across Build, Web, and Console pools before enabling ipv6_sticky.
	b1, _, err := accounts.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderBuild, Name: "b1", SourceKey: "b1", EncryptedAccessToken: "tok-b1", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	w1, _, err := accounts.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderWeb, Name: "w1", SourceKey: "w1", EncryptedAccessToken: "tok-w1", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	c1, _, err := accounts.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderConsole, Name: "c1", SourceKey: "c1", EncryptedAccessToken: "tok-c1", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	if b1.StickyProxyUUID != "" || w1.StickyProxyUUID != "" || c1.StickyProxyUUID != "" {
		t.Fatalf("expected empty UUIDs before ipv6_sticky enabled, got build=%q web=%q console=%q", b1.StickyProxyUUID, w1.StickyProxyUUID, c1.StickyProxyUUID)
	}

	mode := domain.ProxyModeIPv6Sticky
	badURL := "http://emptysuns:pass@129.152.5.138:8080"
	if _, _, err := service.CreateWithBackfill(ctx, Input{
		Name: "bad-sticky", Scope: domain.ScopeBuild, Enabled: true, ProxyMode: &mode, ProxyURL: &badURL,
	}); !errors.Is(err, ErrInvalidIPv6StickyProxy) {
		t.Fatalf("HTTP proxy in ipv6_sticky mode err = %v, want ErrInvalidIPv6StickyProxy", err)
	}

	// Creating a disabled ipv6_sticky node should succeed without triggering backfill.
	goodURL := "socks5://emptysuns-sticky:emptysuns@129.152.5.138:1080"
	disabledNode, backfilled, err := service.CreateWithBackfill(ctx, Input{
		Name: "ipv6-build-node", Scope: domain.ScopeBuild, Enabled: false, ProxyMode: &mode, ProxyURL: &goodURL,
	})
	if err != nil {
		t.Fatalf("create disabled ipv6_sticky node failed: %v", err)
	}
	if backfilled != 0 {
		t.Fatalf("disabled create backfilled = %d, want 0", backfilled)
	}
	if disabledNode.ProxyMode != domain.ProxyModeIPv6Sticky || disabledNode.ProxyPool || !disabledNode.AccountBoundProxy {
		t.Fatalf("public node contract mismatch = %+v", disabledNode)
	}

	// Enabling via UpdateWithBackfill on grok_build should backfill ONLY grok_build accounts.
	enabledNode, backfilled, err := service.UpdateWithBackfill(ctx, disabledNode.ID, Input{
		Name: "ipv6-build-node", Scope: domain.ScopeBuild, Enabled: true, ProxyMode: &mode,
	})
	if err != nil {
		t.Fatalf("enable ipv6_sticky node failed: %v", err)
	}
	if backfilled != 1 {
		t.Fatalf("backfilled = %d, want 1 (grok_build only)", backfilled)
	}
	if enabledNode.ProxyMode != domain.ProxyModeIPv6Sticky || enabledNode.ProxyPool || !enabledNode.AccountBoundProxy {
		t.Fatalf("enabled public node contract mismatch = %+v", enabledNode)
	}

	b1Loaded, err := accounts.Get(ctx, b1.ID)
	if err != nil {
		t.Fatal(err)
	}
	w1Loaded, err := accounts.Get(ctx, w1.ID)
	if err != nil {
		t.Fatal(err)
	}
	c1Loaded, err := accounts.Get(ctx, c1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(b1Loaded.StickyProxyUUID); err != nil {
		t.Fatalf("expected valid Build sticky UUID, got %q (%v)", b1Loaded.StickyProxyUUID, err)
	}
	if w1Loaded.StickyProxyUUID != "" || c1Loaded.StickyProxyUUID != "" {
		t.Fatalf("enabling grok_build ipv6_sticky leaked UUIDs: web=%q console=%q", w1Loaded.StickyProxyUUID, c1Loaded.StickyProxyUUID)
	}

	// Importing a Console account while only Build has ipv6_sticky enabled leaves Console empty.
	c2, _, err := accounts.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderConsole, Name: "c2", SourceKey: "c2", EncryptedAccessToken: "tok-c2", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	if c2.StickyProxyUUID != "" {
		t.Fatalf("Console account imported while only Build is ipv6_sticky unexpectedly got UUID %q", c2.StickyProxyUUID)
	}

	// Disabling the Build ipv6_sticky node preserves existing pinned Build UUIDs.
	if _, _, err := service.UpdateManyEnabledWithBackfill(ctx, []uint64{enabledNode.ID}, false); err != nil {
		t.Fatal(err)
	}
	b1AfterDisable, err := accounts.Get(ctx, b1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if b1AfterDisable.StickyProxyUUID != b1Loaded.StickyProxyUUID {
		t.Fatalf("disabling ipv6_sticky cleared pinned UUID: got %q, want %q", b1AfterDisable.StickyProxyUUID, b1Loaded.StickyProxyUUID)
	}

	// Verify batch enable triggers scoped backfill ONLY on Build pool.
	extraBuild, _, err := accounts.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderBuild, Name: "b2", SourceKey: "b2", EncryptedAccessToken: "tok-b2", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	extraWeb, _, err := accounts.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderWeb, Name: "w2", SourceKey: "w2", EncryptedAccessToken: "tok-w2", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	if extraBuild.StickyProxyUUID != "" || extraWeb.StickyProxyUUID != "" {
		t.Fatalf("accounts inserted while ipv6_sticky disabled unexpectedly got UUIDs: build=%q web=%q", extraBuild.StickyProxyUUID, extraWeb.StickyProxyUUID)
	}
	updatedCount, batchBackfilled, err := service.UpdateManyEnabledWithBackfill(ctx, []uint64{enabledNode.ID}, true)
	if err != nil {
		t.Fatal(err)
	}
	if updatedCount != 1 || batchBackfilled != 1 {
		t.Fatalf("batch enable updated=%d backfilled=%d, want 1, 1", updatedCount, batchBackfilled)
	}
	extraBuildLoaded, err := accounts.Get(ctx, extraBuild.ID)
	if err != nil {
		t.Fatal(err)
	}
	extraWebLoaded, err := accounts.Get(ctx, extraWeb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(extraBuildLoaded.StickyProxyUUID); err != nil {
		t.Fatalf("batch enable did not backfill new Build account: %q (%v)", extraBuildLoaded.StickyProxyUUID, err)
	}
	if extraWebLoaded.StickyProxyUUID != "" {
		t.Fatalf("batch enable on Build leaked UUID to Web account: %q", extraWebLoaded.StickyProxyUUID)
	}
}

func TestIPv6StickyCleanupOnModeSwitchScopeMoveDeleteAndReconcile(t *testing.T) {
	ctx := context.Background()
	service, accounts, egressRepo, cipher := newIPv6StickyTestEnv(t)

	b1, _, err := accounts.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderBuild, Name: "b1", SourceKey: "b1", EncryptedAccessToken: "tok-b1", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	w1, _, err := accounts.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderWeb, Name: "w1", SourceKey: "w1", EncryptedAccessToken: "tok-w1", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	c1, _, err := accounts.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderConsole, Name: "c1", SourceKey: "c1", EncryptedAccessToken: "tok-c1", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}

	stickyMode := domain.ProxyModeIPv6Sticky
	poolMode := domain.ProxyModePool
	socksURL := "socks5://emptysuns-sticky:emptysuns@129.152.5.138:1080"
	httpURL := "http://user:pass@127.0.0.1:8080"

	// 1. Switch last ipv6_sticky node on Build to proxy_pool -> clears Build sticky UUIDs.
	buildNode, backfilled, err := service.CreateWithBackfill(ctx, Input{
		Name: "build-sticky", Scope: domain.ScopeBuild, Enabled: true, ProxyMode: &stickyMode, ProxyURL: &socksURL,
	})
	if err != nil || backfilled != 1 {
		t.Fatalf("create build sticky node: backfilled=%d err=%v", backfilled, err)
	}
	if _, _, err := service.UpdateWithBackfill(ctx, buildNode.ID, Input{
		Name: "build-sticky", Scope: domain.ScopeBuild, Enabled: true, ProxyMode: &poolMode, ProxyURL: &httpURL,
	}); err != nil {
		t.Fatalf("switch build node to proxy_pool failed: %v", err)
	}
	b1Reloaded, err := accounts.Get(ctx, b1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if b1Reloaded.StickyProxyUUID != "" {
		t.Fatalf("switching last Build ipv6_sticky node to proxy_pool did not clear Build UUID: %q", b1Reloaded.StickyProxyUUID)
	}

	// 2. Move last ipv6_sticky node from Build to Web -> clears Build and backfills Web.
	if _, backfilled, err = service.UpdateWithBackfill(ctx, buildNode.ID, Input{
		Name: "build-sticky", Scope: domain.ScopeBuild, Enabled: true, ProxyMode: &stickyMode, ProxyURL: &socksURL,
	}); err != nil || backfilled != 1 {
		t.Fatalf("re-enable build sticky failed: backfilled=%d err=%v", backfilled, err)
	}
	if _, backfilled, err = service.UpdateWithBackfill(ctx, buildNode.ID, Input{
		Name: "web-sticky", Scope: domain.ScopeWeb, Enabled: true, ProxyMode: &stickyMode,
	}); err != nil || backfilled != 1 {
		t.Fatalf("move sticky node Build->Web failed: backfilled=%d err=%v", backfilled, err)
	}
	b1Reloaded, err = accounts.Get(ctx, b1.ID)
	if err != nil {
		t.Fatal(err)
	}
	w1Reloaded, err := accounts.Get(ctx, w1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if b1Reloaded.StickyProxyUUID != "" {
		t.Fatalf("moving last Build sticky node to Web left stale Build UUID: %q", b1Reloaded.StickyProxyUUID)
	}
	if _, err := uuid.Parse(w1Reloaded.StickyProxyUUID); err != nil {
		t.Fatalf("moving sticky node to Web did not backfill Web UUID: %q (%v)", w1Reloaded.StickyProxyUUID, err)
	}

	// 3. Delete preserves UUIDs while a disabled sibling ipv6_sticky node remains (even on asset scope),
	// and clears once the last ipv6_sticky node for that provider is removed.
	webAssetDisabled, _, err := service.CreateWithBackfill(ctx, Input{
		Name: "web-asset-sticky-disabled", Scope: domain.ScopeWebAsset, Enabled: false, ProxyMode: &stickyMode, ProxyURL: &socksURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Delete(ctx, buildNode.ID); err != nil {
		t.Fatal(err)
	}
	w1AfterFirstDelete, err := accounts.Get(ctx, w1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if w1AfterFirstDelete.StickyProxyUUID != w1Reloaded.StickyProxyUUID {
		t.Fatalf("deleting primary Web sticky node while disabled WebAsset sticky node remains changed UUID: got %q, want %q", w1AfterFirstDelete.StickyProxyUUID, w1Reloaded.StickyProxyUUID)
	}
	if err := service.Delete(ctx, webAssetDisabled.ID); err != nil {
		t.Fatal(err)
	}
	w1AfterLastDelete, err := accounts.Get(ctx, w1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if w1AfterLastDelete.StickyProxyUUID != "" {
		t.Fatalf("deleting last Web ipv6_sticky node did not clear Web UUID: %q", w1AfterLastDelete.StickyProxyUUID)
	}

	// 4. DeleteMany clears sticky UUIDs when the provider's last ipv6_sticky node is batch-deleted.
	consoleSticky, backfilled, err := service.CreateWithBackfill(ctx, Input{
		Name: "console-sticky", Scope: domain.ScopeConsole, Enabled: true, ProxyMode: &stickyMode, ProxyURL: &socksURL,
	})
	if err != nil || backfilled != 1 {
		t.Fatalf("create console sticky node: backfilled=%d err=%v", backfilled, err)
	}
	if deleted, err := service.DeleteMany(ctx, []uint64{consoleSticky.ID}); err != nil || deleted != 1 {
		t.Fatalf("DeleteMany console sticky node: deleted=%d err=%v", deleted, err)
	}
	c1AfterBatchDelete, err := accounts.Get(ctx, c1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if c1AfterBatchDelete.StickyProxyUUID != "" {
		t.Fatalf("DeleteMany did not clear Console UUID: %q", c1AfterBatchDelete.StickyProxyUUID)
	}

	// 5. EnsureStickyUUIDsIfActive backfills active Build, scrubs zero-sticky Console,
	// and leaves disabled-sticky Web untouched (preserving pinned UUID, not backfilling missing).
	encryptedSocks, err := cipher.Encrypt(socksURL)
	if err != nil {
		t.Fatal(err)
	}
	encryptedHTTP, err := cipher.Encrypt(httpURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := accounts.EnsureProvidersStickyProxyUUIDs(ctx, accountdomain.ProviderWeb, accountdomain.ProviderConsole); err != nil {
		t.Fatal(err)
	}
	w1Pinned, err := accounts.Get(ctx, w1.ID)
	if err != nil {
		t.Fatal(err)
	}
	w2Missing, _, err := accounts.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderWeb, Name: "w2-missing", SourceKey: "w2-missing", EncryptedAccessToken: "tok-w2m", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := egressRepo.CreateEgressNode(ctx, domain.Node{
		Name: "reconcile-build-enabled", Scope: domain.ScopeBuild, Enabled: true,
		ProxyMode: domain.ProxyModeIPv6Sticky, EncryptedProxyURL: encryptedSocks, Health: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := egressRepo.CreateEgressNode(ctx, domain.Node{
		Name: "reconcile-web-disabled", Scope: domain.ScopeWeb, Enabled: false,
		ProxyMode: domain.ProxyModeIPv6Sticky, EncryptedProxyURL: encryptedSocks, Health: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := egressRepo.CreateEgressNode(ctx, domain.Node{
		Name: "reconcile-console-pool", Scope: domain.ScopeConsole, Enabled: true,
		ProxyMode: domain.ProxyModePool, ProxyPool: true, EncryptedProxyURL: encryptedHTTP, Health: 1,
	}); err != nil {
		t.Fatal(err)
	}

	reconciled, err := service.EnsureStickyUUIDsIfActive(ctx)
	if err != nil {
		t.Fatalf("EnsureStickyUUIDsIfActive failed: %v", err)
	}
	if reconciled != 1 {
		t.Fatalf("EnsureStickyUUIDsIfActive backfilled = %d, want 1 (Build only)", reconciled)
	}
	b1Final, err := accounts.Get(ctx, b1.ID)
	if err != nil {
		t.Fatal(err)
	}
	w1Final, err := accounts.Get(ctx, w1.ID)
	if err != nil {
		t.Fatal(err)
	}
	w2Final, err := accounts.Get(ctx, w2Missing.ID)
	if err != nil {
		t.Fatal(err)
	}
	c1Final, err := accounts.Get(ctx, c1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(b1Final.StickyProxyUUID); err != nil {
		t.Fatalf("EnsureStickyUUIDsIfActive did not backfill Build: %q (%v)", b1Final.StickyProxyUUID, err)
	}
	if w1Final.StickyProxyUUID != w1Pinned.StickyProxyUUID {
		t.Fatalf("EnsureStickyUUIDsIfActive modified disabled-sticky Web pinned UUID: got %q, want %q", w1Final.StickyProxyUUID, w1Pinned.StickyProxyUUID)
	}
	if w2Final.StickyProxyUUID != "" {
		t.Fatalf("EnsureStickyUUIDsIfActive backfilled disabled-sticky Web account: %q", w2Final.StickyProxyUUID)
	}
	if c1Final.StickyProxyUUID != "" {
		t.Fatalf("EnsureStickyUUIDsIfActive did not scrub stale Console UUID: %q", c1Final.StickyProxyUUID)
	}
}

func TestLegacyProxyPoolCompatibilityAndFallbackRejection(t *testing.T) {
	ctx := context.Background()
	service, _, _, _ := newIPv6StickyTestEnv(t)

	poolFlag := true
	poolURL := "http://user:pass@127.0.0.1:8080"
	poolNode, err := service.Create(ctx, Input{
		Name: "legacy-pool", Scope: domain.ScopeBuild, Enabled: true, ProxyPool: &poolFlag, ProxyURL: &poolURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if poolNode.ProxyMode != domain.ProxyModePool || !poolNode.ProxyPool || poolNode.AccountBoundProxy {
		t.Fatalf("legacy proxyPool node = %+v", poolNode)
	}

	stickyMode := domain.ProxyModeIPv6Sticky
	stickyURL := "socks5://emptysuns-sticky:emptysuns@129.152.5.138:1080"
	stickyNode, err := service.Create(ctx, Input{
		Name: "sticky-build", Scope: domain.ScopeBuild, Enabled: true, ProxyMode: &stickyMode, ProxyURL: &stickyURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.UpdateOperationsConfig(ctx, OperationsConfigInput{
		ProbeProvider:             domain.ProbeProviderCloudflare,
		ProbeIntervalSeconds:      300,
		AssignmentIntervalSeconds: 300,
		Fallbacks: map[domain.Scope]FallbackConfigInput{
			domain.ScopeBuild: {Mode: domain.FallbackModeFixed, NodeID: stickyNode.ID},
		},
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("setting ipv6_sticky node as fixed fallback err = %v, want ErrInvalidInput", err)
	}
}

func TestProxyProfileUpdateRejectsIncompatibleURLForIPv6StickyNode(t *testing.T) {
	ctx := context.Background()
	service, _, _, _ := newIPv6StickyTestEnv(t)

	socksURL := "socks5://emptysuns-sticky:emptysuns@129.152.5.138:1080"
	profile, err := service.CreateProxyProfile(ctx, ProxyProfileInput{Name: "ipv6-profile", ProxyURL: &socksURL})
	if err != nil {
		t.Fatal(err)
	}
	mode := domain.ProxyModeIPv6Sticky
	profileID := profile.ID
	if _, err := service.Create(ctx, Input{
		Name: "profile-sticky-node", Scope: domain.ScopeWeb, Enabled: true, ProxyMode: &mode, ProxyProfileID: &profileID,
	}); err != nil {
		t.Fatalf("create ipv6_sticky node from SOCKS5 profile failed: %v", err)
	}

	httpURL := "http://user:pass@127.0.0.1:8080"
	if _, err := service.UpdateProxyProfile(ctx, profile.ID, ProxyProfileInput{Name: "ipv6-profile", ProxyURL: &httpURL}); !errors.Is(err, ErrInvalidIPv6StickyProxy) {
		t.Fatalf("UpdateProxyProfile to HTTP for ipv6_sticky node err = %v, want ErrInvalidIPv6StickyProxy", err)
	}
}
