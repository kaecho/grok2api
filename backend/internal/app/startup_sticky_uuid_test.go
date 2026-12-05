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

	// Seed an account BEFORE creating the enabled ipv6_sticky node directly in DB
	// (simulating an upgrade or restart where an ipv6_sticky node is already enabled).
	seeded, _, err := accountRepo.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderWeb, Name: "pre-existing", SourceKey: "pre-existing",
		EncryptedAccessToken: "tok-pre", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	if seeded.StickyProxyUUID != "" {
		t.Fatalf("expected empty UUID before startup reconcile, got %q", seeded.StickyProxyUUID)
	}
	encryptedProxy, err := cipher.Encrypt("socks5://emptysuns-sticky:emptysuns@129.152.5.138:1080")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := egressRepo.CreateEgressNode(ctx, egressdomain.Node{
		Name: "ipv6-startup", Scope: egressdomain.ScopeWeb, Enabled: true,
		ProxyMode: egressdomain.ProxyModeIPv6Sticky, EncryptedProxyURL: encryptedProxy, Health: 1,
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

	reloaded, err := accountRepo.Get(ctx, seeded.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(reloaded.StickyProxyUUID); err != nil {
		t.Fatalf("expected valid sticky UUID after reconcileStartup, got %q (%v)", reloaded.StickyProxyUUID, err)
	}
}
