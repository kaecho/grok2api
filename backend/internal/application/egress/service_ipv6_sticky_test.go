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
	for _, seed := range []accountdomain.Credential{
		{Provider: accountdomain.ProviderBuild, Name: "b1", SourceKey: "b1", EncryptedAccessToken: "tok-b1", Enabled: true, AuthStatus: accountdomain.AuthStatusActive},
		{Provider: accountdomain.ProviderWeb, Name: "w1", SourceKey: "w1", EncryptedAccessToken: "tok-w1", Enabled: true, AuthStatus: accountdomain.AuthStatusActive},
		{Provider: accountdomain.ProviderConsole, Name: "c1", SourceKey: "c1", EncryptedAccessToken: "tok-c1", Enabled: true, AuthStatus: accountdomain.AuthStatusActive},
	} {
		created, _, err := accounts.UpsertByIdentity(ctx, seed)
		if err != nil {
			t.Fatal(err)
		}
		if created.StickyProxyUUID != "" {
			t.Fatalf("expected empty UUID before ipv6_sticky enabled, got %q", created.StickyProxyUUID)
		}
	}

	mode := domain.ProxyModeIPv6Sticky
	badURL := "http://emptysuns:pass@129.152.5.138:8080"
	if _, _, err := service.CreateWithBackfill(ctx, Input{
		Name: "bad-sticky", Scope: domain.ScopeWeb, Enabled: true, ProxyMode: &mode, ProxyURL: &badURL,
	}); !errors.Is(err, ErrInvalidIPv6StickyProxy) {
		t.Fatalf("HTTP proxy in ipv6_sticky mode err = %v, want ErrInvalidIPv6StickyProxy", err)
	}

	// Creating a disabled ipv6_sticky node should succeed without triggering backfill.
	goodURL := "socks5://emptysuns-sticky:emptysuns@129.152.5.138:1080"
	disabledNode, backfilled, err := service.CreateWithBackfill(ctx, Input{
		Name: "ipv6-node", Scope: domain.ScopeWeb, Enabled: false, ProxyMode: &mode, ProxyURL: &goodURL,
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

	// Enabling via UpdateWithBackfill should backfill all 3 accounts.
	enabledNode, backfilled, err := service.UpdateWithBackfill(ctx, disabledNode.ID, Input{
		Name: "ipv6-node", Scope: domain.ScopeWeb, Enabled: true, ProxyMode: &mode,
	})
	if err != nil {
		t.Fatalf("enable ipv6_sticky node failed: %v", err)
	}
	if backfilled != 3 {
		t.Fatalf("backfilled = %d, want 3", backfilled)
	}
	if enabledNode.ProxyMode != domain.ProxyModeIPv6Sticky || enabledNode.ProxyPool || !enabledNode.AccountBoundProxy {
		t.Fatalf("enabled public node contract mismatch = %+v", enabledNode)
	}

	// Verify batch enable triggers backfill on newly seeded account.
	if _, _, err := service.UpdateManyEnabledWithBackfill(ctx, []uint64{enabledNode.ID}, false); err != nil {
		t.Fatal(err)
	}
	extra, _, err := accounts.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderWeb, Name: "w2", SourceKey: "w2", EncryptedAccessToken: "tok-w2", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	if extra.StickyProxyUUID != "" {
		t.Fatalf("account inserted while ipv6_sticky disabled unexpectedly got UUID %q", extra.StickyProxyUUID)
	}
	updatedCount, batchBackfilled, err := service.UpdateManyEnabledWithBackfill(ctx, []uint64{enabledNode.ID}, true)
	if err != nil {
		t.Fatal(err)
	}
	if updatedCount != 1 || batchBackfilled != 1 {
		t.Fatalf("batch enable updated=%d backfilled=%d, want 1, 1", updatedCount, batchBackfilled)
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
