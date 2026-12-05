package account

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	accountdomain "github.com/chenyme/grok2api/backend/internal/domain/account"
	"github.com/chenyme/grok2api/backend/internal/infra/persistence/relational"
	"github.com/chenyme/grok2api/backend/internal/infra/provider"
	"github.com/chenyme/grok2api/backend/internal/infra/runtime/memory"
	"github.com/chenyme/grok2api/backend/internal/infra/security"
	"github.com/google/uuid"
)

type stickyUUIDEvictorRecorder struct {
	evicted []string
}

func (r *stickyUUIDEvictorRecorder) EvictStickyUUIDs(uuids ...string) {
	r.evicted = append(r.evicted, uuids...)
}

func TestRotateStickyProxyUUIDAndBatchEvictPreviousUUIDs(t *testing.T) {
	ctx := context.Background()
	db, err := relational.OpenSQLite(ctx, filepath.Join(t.TempDir(), "account-service-sticky.db"))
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
	service := NewService(accountRepo, auditRepo, memory.NewDeviceSessionStore(), memory.NewStickyStore(), provider.NewRegistry(), cipher, memory.NewLockStore())
	recorder := &stickyUUIDEvictorRecorder{}
	service.SetStickyUUIDEvictor(recorder)

	w1, _, err := accountRepo.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderWeb, Name: "web-1", SourceKey: "web-1", EncryptedAccessToken: "tok-w1", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	w2, _, err := accountRepo.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderWeb, Name: "web-2", SourceKey: "web-2", EncryptedAccessToken: "tok-w2", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	b1, _, err := accountRepo.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderBuild, Name: "build-1", SourceKey: "build-1", EncryptedAccessToken: "tok-b1", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := accountRepo.EnsureAllStickyProxyUUIDs(ctx); err != nil {
		t.Fatal(err)
	}
	w1Before, err := accountRepo.Get(ctx, w1.ID)
	if err != nil {
		t.Fatal(err)
	}
	w2Before, err := accountRepo.Get(ctx, w2.ID)
	if err != nil {
		t.Fatal(err)
	}

	view, err := service.RotateStickyProxyUUID(ctx, w1.ID)
	if err != nil {
		t.Fatalf("RotateStickyProxyUUID failed: %v", err)
	}
	if _, err := uuid.Parse(view.Credential.StickyProxyUUID); err != nil || view.Credential.StickyProxyUUID == w1Before.StickyProxyUUID {
		t.Fatalf("rotated UUID = %q, previous = %q", view.Credential.StickyProxyUUID, w1Before.StickyProxyUUID)
	}
	if !slices.Equal(recorder.evicted, []string{w1Before.StickyProxyUUID}) {
		t.Fatalf("evicted = %v, want [%s]", recorder.evicted, w1Before.StickyProxyUUID)
	}

	if _, err := service.RotateStickyProxyUUID(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing account rotate err = %v, want ErrNotFound", err)
	}

	if _, err := service.BatchRotateStickyProxyUUID(ctx, accountdomain.ProviderWeb, []uint64{w1.ID, b1.ID}); !errors.Is(err, ErrAccountPoolMismatch) {
		t.Fatalf("cross-pool batch rotate err = %v, want ErrAccountPoolMismatch", err)
	}

	recorder.evicted = nil
	updated, err := service.BatchRotateStickyProxyUUID(ctx, accountdomain.ProviderWeb, []uint64{w1.ID, w2.ID})
	if err != nil {
		t.Fatalf("BatchRotateStickyProxyUUID failed: %v", err)
	}
	if updated != 2 {
		t.Fatalf("updated = %d, want 2", updated)
	}
	wantEvicted := []string{view.Credential.StickyProxyUUID, w2Before.StickyProxyUUID}
	slices.Sort(recorder.evicted)
	slices.Sort(wantEvicted)
	if !slices.Equal(recorder.evicted, wantEvicted) {
		t.Fatalf("batch evicted = %v, want %v", recorder.evicted, wantEvicted)
	}
}
