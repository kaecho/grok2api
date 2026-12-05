package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"

	egressapp "github.com/chenyme/grok2api/backend/internal/application/egress"
	accountdomain "github.com/chenyme/grok2api/backend/internal/domain/account"
	"github.com/chenyme/grok2api/backend/internal/infra/persistence/relational"
	"github.com/chenyme/grok2api/backend/internal/infra/security"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func newEgressHTTPTestRouter(t *testing.T) (*gin.Engine, *relational.AccountRepository) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	db, err := relational.OpenSQLite(ctx, filepath.Join(t.TempDir(), "egress-http-sticky.db"))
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
	service := egressapp.NewService(egressRepo, cipher, "test-ua", accounts)

	engine := gin.New()
	NewHandler(service).Register(engine.Group("/api/admin/v1"))
	return engine, accounts
}

func TestEgressHTTPContractIPv6StickyModeAndBackfill(t *testing.T) {
	ctx := context.Background()
	router, accounts := newEgressHTTPTestRouter(t)

	var webAccIDs []uint64
	for _, name := range []string{"acc-1", "acc-2"} {
		created, _, err := accounts.UpsertByIdentity(ctx, accountdomain.Credential{
			Provider: accountdomain.ProviderWeb, Name: name, SourceKey: name, EncryptedAccessToken: "tok-" + name, Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
		})
		if err != nil {
			t.Fatal(err)
		}
		webAccIDs = append(webAccIDs, created.ID)
	}
	consoleAcc, _, err := accounts.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderConsole, Name: "console-1", SourceKey: "console-1", EncryptedAccessToken: "tok-console-1", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Invalid URL for ipv6_sticky returns 400 invalidIPv6StickyProxy.
	badBody := `{"name":"bad","scope":"grok_web","enabled":true,"proxyMode":"ipv6_sticky","proxyURL":"http://user:pass@127.0.0.1:8080"}`
	req := httptest.NewRequest(http.MethodPost, "/api/admin/v1/egress-nodes", bytes.NewBufferString(badBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad ipv6_sticky status = %d body=%s", rec.Code, rec.Body.String())
	}
	var errResp struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatal(err)
	}
	if errResp.Error.Code != "invalidIPv6StickyProxy" {
		t.Fatalf("error code = %q, want invalidIPv6StickyProxy", errResp.Error.Code)
	}

	// 2. Create enabled ipv6_sticky node returns proxyMode="ipv6_sticky", proxyPool=false, accountBoundProxy=true, backfilledUuids=2.
	goodBody := `{"name":"ipv6-sticky-1","scope":"grok_web","enabled":true,"proxyMode":"ipv6_sticky","proxyURL":"socks5://emptysuns-sticky:emptysuns@129.152.5.138:1080"}`
	req = httptest.NewRequest(http.MethodPost, "/api/admin/v1/egress-nodes", bytes.NewBufferString(goodBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create ipv6_sticky status = %d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		Data struct {
			ID                string `json:"id"`
			ProxyMode         string `json:"proxyMode"`
			ProxyPool         bool   `json:"proxyPool"`
			AccountBoundProxy bool   `json:"accountBoundProxy"`
			BackfilledUUIDs   int64  `json:"backfilledUuids"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Data.ProxyMode != "ipv6_sticky" || created.Data.ProxyPool || !created.Data.AccountBoundProxy || created.Data.BackfilledUUIDs != 2 {
		t.Fatalf("created payload = %+v", created.Data)
	}
	consoleAfterWebSticky, err := accounts.Get(ctx, consoleAcc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if consoleAfterWebSticky.StickyProxyUUID != "" {
		t.Fatalf("grok_web ipv6_sticky create leaked UUID to Console account: %q", consoleAfterWebSticky.StickyProxyUUID)
	}

	// 3. Disable via batch PATCH, seed one Build + one Web account, then batch enable -> returns backfilledUuids=1 (Web only).
	nodeID, err := strconv.ParseUint(created.Data.ID, 10, 64)
	if err != nil || nodeID == 0 {
		t.Fatalf("invalid created node ID %q", created.Data.ID)
	}
	disableBody := `{"ids":["` + created.Data.ID + `"],"enabled":false}`
	req = httptest.NewRequest(http.MethodPatch, "/api/admin/v1/egress-nodes/batch", bytes.NewBufferString(disableBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("batch disable status = %d body=%s", rec.Code, rec.Body.String())
	}

	buildAcc, _, err := accounts.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderBuild, Name: "acc-3", SourceKey: "acc-3", EncryptedAccessToken: "tok-acc-3", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	webAcc3, _, err := accounts.UpsertByIdentity(ctx, accountdomain.Credential{
		Provider: accountdomain.ProviderWeb, Name: "acc-4", SourceKey: "acc-4", EncryptedAccessToken: "tok-acc-4", Enabled: true, AuthStatus: accountdomain.AuthStatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}
	webAccIDs = append(webAccIDs, webAcc3.ID)

	enableBody := `{"ids":["` + created.Data.ID + `"],"enabled":true}`
	req = httptest.NewRequest(http.MethodPatch, "/api/admin/v1/egress-nodes/batch", bytes.NewBufferString(enableBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("batch enable status = %d body=%s", rec.Code, rec.Body.String())
	}
	var batchResp struct {
		Data struct {
			Updated         int64 `json:"updated"`
			BackfilledUUIDs int64 `json:"backfilledUuids"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &batchResp); err != nil {
		t.Fatal(err)
	}
	if batchResp.Data.Updated != 1 || batchResp.Data.BackfilledUUIDs != 1 {
		t.Fatalf("batch enable payload = %+v", batchResp.Data)
	}
	buildAfterBatch, err := accounts.Get(ctx, buildAcc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if buildAfterBatch.StickyProxyUUID != "" {
		t.Fatalf("batch enable on grok_web leaked UUID to Build account: %q", buildAfterBatch.StickyProxyUUID)
	}
	web3AfterBatch, err := accounts.Get(ctx, webAcc3.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(web3AfterBatch.StickyProxyUUID); err != nil {
		t.Fatalf("batch enable did not backfill new Web account: %q (%v)", web3AfterBatch.StickyProxyUUID, err)
	}

	// 4. Deleting the last grok_web ipv6_sticky node clears Web sticky UUIDs.
	req = httptest.NewRequest(http.MethodDelete, "/api/admin/v1/egress-nodes/"+created.Data.ID, nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete ipv6_sticky status = %d body=%s", rec.Code, rec.Body.String())
	}
	for _, id := range webAccIDs {
		loaded, getErr := accounts.Get(ctx, id)
		if getErr != nil {
			t.Fatal(getErr)
		}
		if loaded.StickyProxyUUID != "" {
			t.Fatalf("Web account %d sticky UUID not cleared after deleting last ipv6_sticky node: %q", id, loaded.StickyProxyUUID)
		}
	}
}
