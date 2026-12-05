package account

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"

	accountapp "github.com/chenyme/grok2api/backend/internal/application/account"
	accountdomain "github.com/chenyme/grok2api/backend/internal/domain/account"
	"github.com/chenyme/grok2api/backend/internal/infra/persistence/relational"
	"github.com/chenyme/grok2api/backend/internal/infra/provider"
	"github.com/chenyme/grok2api/backend/internal/infra/runtime/memory"
	"github.com/chenyme/grok2api/backend/internal/infra/security"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func TestAccountHTTPStickyProxyUUIDEndpoints(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	db, err := relational.OpenSQLite(ctx, filepath.Join(t.TempDir(), "account-http-sticky.db"))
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
	service := accountapp.NewService(accountRepo, auditRepo, memory.NewDeviceSessionStore(), memory.NewStickyStore(), provider.NewRegistry(), cipher, memory.NewLockStore())

	router := gin.New()
	NewHandler(service, nil).Register(router.Group("/api/admin/v1"))

	w1, _, err := accountRepo.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderWeb, Name: "web-1", SourceKey: "web-1", EncryptedAccessToken: "tok-w1", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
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

	// 1. Rotate single account -> generates UUID even if previously empty and returns AccountDTO with stickyProxyUuid.
	req := httptest.NewRequest(http.MethodPost, "/api/admin/v1/accounts/"+strconv.FormatUint(w1.ID, 10)+"/rotate-sticky-uuid", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("single rotate status = %d body=%s", rec.Code, rec.Body.String())
	}
	var rotated struct {
		Data struct {
			ID              string `json:"id"`
			StickyProxyUUID string `json:"stickyProxyUuid"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rotated); err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(rotated.Data.StickyProxyUUID); err != nil {
		t.Fatalf("rotated stickyProxyUuid = %q (%v)", rotated.Data.StickyProxyUUID, err)
	}

	// 2. GET /accounts?search=<uuid-prefix> finds the account and exposes stickyProxyUuid.
	req = httptest.NewRequest(http.MethodGet, "/api/admin/v1/accounts?search="+rotated.Data.StickyProxyUUID[:8], nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("search status = %d body=%s", rec.Code, rec.Body.String())
	}
	var listed struct {
		Data struct {
			Total int64 `json:"total"`
			Items []struct {
				ID              string `json:"id"`
				StickyProxyUUID string `json:"stickyProxyUuid"`
			} `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if listed.Data.Total != 1 || len(listed.Data.Items) != 1 || listed.Data.Items[0].StickyProxyUUID != rotated.Data.StickyProxyUUID {
		t.Fatalf("search response = %+v", listed.Data)
	}

	// 3. Single rotate missing account -> 404 accountNotFound.
	req = httptest.NewRequest(http.MethodPost, "/api/admin/v1/accounts/999999/rotate-sticky-uuid", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing rotate status = %d body=%s", rec.Code, rec.Body.String())
	}

	// 4. Batch rotate invalid provider -> 400 invalidProvider.
	badProviderBody := `{"provider":"unknown","ids":["` + strconv.FormatUint(w1.ID, 10) + `"]}`
	req = httptest.NewRequest(http.MethodPost, "/api/admin/v1/accounts/batch/rotate-sticky-uuid", bytes.NewBufferString(badProviderBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid provider status = %d body=%s", rec.Code, rec.Body.String())
	}

	// 5. Batch rotate cross-pool -> 409 accountPoolMismatch.
	mismatchBody := `{"provider":"grok_web","ids":["` + strconv.FormatUint(w1.ID, 10) + `","` + strconv.FormatUint(b1.ID, 10) + `"]}`
	req = httptest.NewRequest(http.MethodPost, "/api/admin/v1/accounts/batch/rotate-sticky-uuid", bytes.NewBufferString(mismatchBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("pool mismatch status = %d body=%s", rec.Code, rec.Body.String())
	}

	// 6. Batch rotate valid -> 200 { updated: 1 } and UUID changes.
	validBatchBody := `{"provider":"grok_web","ids":["` + strconv.FormatUint(w1.ID, 10) + `"]}`
	req = httptest.NewRequest(http.MethodPost, "/api/admin/v1/accounts/batch/rotate-sticky-uuid", bytes.NewBufferString(validBatchBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid batch rotate status = %d body=%s", rec.Code, rec.Body.String())
	}
	var batchResp struct {
		Data struct {
			Updated int64 `json:"updated"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &batchResp); err != nil {
		t.Fatal(err)
	}
	if batchResp.Data.Updated != 1 {
		t.Fatalf("batch updated = %d, want 1", batchResp.Data.Updated)
	}
	reloaded, err := accountRepo.Get(ctx, w1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.StickyProxyUUID == rotated.Data.StickyProxyUUID {
		t.Fatalf("UUID did not rotate on batch call: still %q", reloaded.StickyProxyUUID)
	}
}
