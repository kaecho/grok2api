package app

import (
	"context"
	"log/slog"
	"path/filepath"
	"testing"

	accountapp "github.com/chenyme/grok2api/backend/internal/application/account"
	clientkeyapp "github.com/chenyme/grok2api/backend/internal/application/clientkey"
	egressapp "github.com/chenyme/grok2api/backend/internal/application/egress"
	gatewayapp "github.com/chenyme/grok2api/backend/internal/application/gateway"
	accountdomain "github.com/chenyme/grok2api/backend/internal/domain/account"
	egressdomain "github.com/chenyme/grok2api/backend/internal/domain/egress"
	"github.com/chenyme/grok2api/backend/internal/infra/persistence/relational"
	"github.com/chenyme/grok2api/backend/internal/infra/provider"
	"github.com/chenyme/grok2api/backend/internal/infra/runtime/memory"
	"github.com/chenyme/grok2api/backend/internal/infra/security"
	"github.com/google/uuid"
)

func TestReconcileStartupBackfillsStickyUUIDsWhenIPv6StickyEnabled(t *testing.T) {
	ctx := context.Background()
	db, err := relational.OpenSQLite(ctx, filepath.Join(t.TempDir(), "startup-sticky.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.InitializeSchema(ctx); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewCipher("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err != nil {
		t.Fatal(err)
	}
	accountRepo := relational.NewAccountRepository(db)
	auditRepo := relational.NewAuditRepository(db)
	clientKeyRepo := relational.NewClientKeyRepository(db)
	egressRepo := relational.NewEgressRepository(db)
	responseRepo := relational.NewResponseRepository(db)

	// Seed accounts across all 3 pools before creating egress nodes directly in DB:
	// - Build has an enabled ipv6_sticky node -> must backfill missing Build UUID.
	// - Console has only a proxy_pool node (zero ipv6_sticky nodes) -> must scrub stale Console UUID.
	// - Web has a disabled ipv6_sticky node -> must preserve pinned Web UUID and NOT backfill missing Web account.
	buildSeeded, _, err := accountRepo.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderBuild, Name: "build-pre", SourceKey: "build-pre",
		EncryptedAccessToken: "tok-build-pre", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	consoleStale, _, err := accountRepo.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderConsole, Name: "console-stale", SourceKey: "console-stale",
		EncryptedAccessToken: "tok-console-stale", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	webPinned, _, err := accountRepo.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderWeb, Name: "web-pinned", SourceKey: "web-pinned",
		EncryptedAccessToken: "tok-web-pinned", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	if buildSeeded.StickyProxyUUID != "" || consoleStale.StickyProxyUUID != "" || webPinned.StickyProxyUUID != "" {
		t.Fatalf("expected empty UUIDs before seeding stale/pinned state: build=%q console=%q web=%q", buildSeeded.StickyProxyUUID, consoleStale.StickyProxyUUID, webPinned.StickyProxyUUID)
	}
	if _, err := accountRepo.EnsureProvidersStickyProxyUUIDs(ctx, accountdomain.ProviderConsole, accountdomain.ProviderWeb); err != nil {
		t.Fatal(err)
	}
	webPinnedLoaded, err := accountRepo.Get(ctx, webPinned.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(webPinnedLoaded.StickyProxyUUID); err != nil {
		t.Fatalf("expected valid pinned Web UUID, got %q (%v)", webPinnedLoaded.StickyProxyUUID, err)
	}
	webMissing, _, err := accountRepo.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderWeb, Name: "web-missing", SourceKey: "web-missing",
		EncryptedAccessToken: "tok-web-missing", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	encryptedSocks, err := cipher.Encrypt("socks5://emptysuns-sticky:emptysuns@129.152.5.138:1080")
	if err != nil {
		t.Fatal(err)
	}
	encryptedPool, err := cipher.Encrypt("http://user:pass@127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := egressRepo.CreateEgressNode(ctx, egressdomain.Node{
		Name: "ipv6-startup-build", Scope: egressdomain.ScopeBuild, Enabled: true,
		ProxyMode: egressdomain.ProxyModeIPv6Sticky, EncryptedProxyURL: encryptedSocks, Health: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := egressRepo.CreateEgressNode(ctx, egressdomain.Node{
		Name: "ipv6-startup-web-disabled", Scope: egressdomain.ScopeWeb, Enabled: false,
		ProxyMode: egressdomain.ProxyModeIPv6Sticky, EncryptedProxyURL: encryptedSocks, Health: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := egressRepo.CreateEgressNode(ctx, egressdomain.Node{
		Name: "pool-startup-console", Scope: egressdomain.ScopeConsole, Enabled: true,
		ProxyMode: egressdomain.ProxyModePool, ProxyPool: true, EncryptedProxyURL: encryptedPool, Health: 1,
	}); err != nil {
		t.Fatal(err)
	}

	accountService := accountapp.NewService(accountRepo, auditRepo, memory.NewDeviceSessionStore(), memory.NewStickyStore(), provider.NewRegistry(), cipher, memory.NewLockStore())
	clientKeyService := clientkeyapp.NewService(clientKeyRepo, memory.NewRateLimiter(), memory.NewConcurrencyLimiter(), 60, 10, cipher)
	egressService := egressapp.NewService(egressRepo, cipher, "test-ua", accountRepo)
	gatewayService := gatewayapp.NewService(nil, nil, accountService, clientKeyService, provider.NewRegistry(), nil, responseRepo, 1)

	application := &Application{
		logger:      slog.Default(),
		accounts:    accountService,
		clientKeys:  clientKeyService,
		gateway:     gatewayService,
		accountRepo: accountRepo,
		egressOps:   egressService,
		startup:     newStartupState(0),
	}
	application.reconcileStartup(ctx)

	buildReloaded, err := accountRepo.Get(ctx, buildSeeded.ID)
	if err != nil {
		t.Fatal(err)
	}
	consoleReloaded, err := accountRepo.Get(ctx, consoleStale.ID)
	if err != nil {
		t.Fatal(err)
	}
	webPinnedReloaded, err := accountRepo.Get(ctx, webPinned.ID)
	if err != nil {
		t.Fatal(err)
	}
	webMissingReloaded, err := accountRepo.Get(ctx, webMissing.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(buildReloaded.StickyProxyUUID); err != nil {
		t.Fatalf("expected valid Build sticky UUID after reconcileStartup, got %q (%v)", buildReloaded.StickyProxyUUID, err)
	}
	if consoleReloaded.StickyProxyUUID != "" {
		t.Fatalf("expected stale Console sticky UUID to be scrubbed on reconcileStartup, got %q", consoleReloaded.StickyProxyUUID)
	}
	if webPinnedReloaded.StickyProxyUUID != webPinnedLoaded.StickyProxyUUID {
		t.Fatalf("expected disabled-sticky Web pinned UUID to be preserved: got %q, want %q", webPinnedReloaded.StickyProxyUUID, webPinnedLoaded.StickyProxyUUID)
	}
	if webMissingReloaded.StickyProxyUUID != "" {
		t.Fatalf("expected disabled-sticky Web missing account to remain empty, got %q", webMissingReloaded.StickyProxyUUID)
	}
}
