package egress

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	accountdomain "github.com/chenyme/grok2api/backend/internal/domain/account"
	domain "github.com/chenyme/grok2api/backend/internal/domain/egress"
	"github.com/chenyme/grok2api/backend/internal/infra/security"
	"github.com/chenyme/grok2api/backend/internal/repository"
)

type ipv6StickyNodeRepo struct {
	mu      sync.Mutex
	nodes   map[uint64]domain.Node
	updated []domain.Node
}

func (r *ipv6StickyNodeRepo) ListEgressNodes(_ context.Context, scope domain.Scope, _ repository.SortQuery) ([]domain.Node, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	result := make([]domain.Node, 0, len(r.nodes))
	for _, node := range r.nodes {
		if scope == "" || node.Scope == scope {
			result = append(result, node)
		}
	}
	return result, nil
}

func (r *ipv6StickyNodeRepo) ListEgressNodePage(context.Context, repository.EgressNodeListQuery) ([]domain.Node, int64, error) {
	return nil, 0, nil
}

func (r *ipv6StickyNodeRepo) GetEgressNode(_ context.Context, id uint64) (domain.Node, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	node, ok := r.nodes[id]
	if !ok {
		return domain.Node{}, repository.ErrNotFound
	}
	return node, nil
}

func (r *ipv6StickyNodeRepo) CreateEgressNode(_ context.Context, value domain.Node) (domain.Node, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nodes[value.ID] = value
	return value, nil
}

func (r *ipv6StickyNodeRepo) UpdateEgressNode(_ context.Context, value domain.Node) (domain.Node, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nodes[value.ID] = value
	r.updated = append(r.updated, value)
	return value, nil
}

func (r *ipv6StickyNodeRepo) DeleteEgressNode(context.Context, uint64) error { return nil }

type stubStickyUUIDEnsurer struct {
	mu     sync.Mutex
	uuids  map[uint64]string
	calls  []uint64
	errFor map[uint64]error
}

func (s *stubStickyUUIDEnsurer) EnsureAccountStickyProxyUUID(_ context.Context, accountID uint64) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, accountID)
	if err, ok := s.errFor[accountID]; ok {
		return "", err
	}
	return s.uuids[accountID], nil
}

type stubIPv6StickySolver struct {
	mu     sync.Mutex
	called []string
}

func (s *stubIPv6StickySolver) Solve(_ context.Context, _ ClearanceConfig, proxyURL string) (clearanceSolution, error) {
	s.mu.Lock()
	s.called = append(s.called, proxyURL)
	s.mu.Unlock()
	return clearanceSolution{Cookies: "cf_clearance=ok", UserAgent: "solver-ua"}, nil
}

func TestIPv6StickyAcquireCredentialAndClientIsolation(t *testing.T) {
	cipher, err := security.NewCipher("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := cipher.Encrypt("socks5://emptysuns-sticky:emptysuns@129.152.5.138:1080")
	if err != nil {
		t.Fatal(err)
	}
	repo := &ipv6StickyNodeRepo{nodes: map[uint64]domain.Node{
		1: {
			ID: 1, Name: "ipv6-web", Scope: domain.ScopeWeb, Enabled: true,
			ProxyMode: domain.ProxyModeIPv6Sticky, EncryptedProxyURL: encrypted, Health: 1,
		},
		2: {
			ID: 2, Name: "ipv6-build", Scope: domain.ScopeBuild, Enabled: true,
			ProxyMode: domain.ProxyModeIPv6Sticky, EncryptedProxyURL: encrypted, Health: 1,
		},
	}}
	manager := NewManager(repo, cipher)
	var buildClientProxies []string
	var buildClients []*scriptedRequestClient
	manager.newBuildClient = func(proxyURL string, _ time.Duration) (requestClient, error) {
		buildClientProxies = append(buildClientProxies, proxyURL)
		client := &scriptedRequestClient{}
		buildClients = append(buildClients, client)
		return client, nil
	}

	const uuidA = "550e8400-e29b-41d4-a716-446655440001"
	const uuidB = "550e8400-e29b-41d4-a716-446655440002"

	// Web AcquireCredential pins username to emptysuns-sticky-<uuid> (no double -sticky-sticky-).
	webLeaseA, err := manager.AcquireCredential(context.Background(), domain.ScopeWeb, accountdomain.Credential{
		ID: 10, Provider: accountdomain.ProviderWeb, StickyProxyUUID: uuidA,
	})
	if err != nil {
		t.Fatalf("web AcquireCredential A failed: %v", err)
	}
	defer webLeaseA.Release()
	wantProxyA := "socks5://emptysuns-sticky-" + uuidA + ":emptysuns@129.152.5.138:1080"
	if webLeaseA.ProxyURL != wantProxyA {
		t.Fatalf("webLeaseA.ProxyURL = %q, want %q", webLeaseA.ProxyURL, wantProxyA)
	}
	if !webLeaseA.sticky || !webLeaseA.proxyPool || webLeaseA.freshTunnel {
		t.Fatalf("webLeaseA flags sticky=%v proxyPool=%v freshTunnel=%v, want true/true/false", webLeaseA.sticky, webLeaseA.proxyPool, webLeaseA.freshTunnel)
	}

	// Build WithCredential + AcquireIfConfigured isolates clients per UUID and reuses keep-alive per UUID.
	ctxA := WithCredential(context.Background(), accountdomain.Credential{
		ID: 20, Provider: accountdomain.ProviderBuild, StickyProxyUUID: uuidA,
	})
	ctxB := WithCredential(context.Background(), accountdomain.Credential{
		ID: 21, Provider: accountdomain.ProviderBuild, StickyProxyUUID: uuidB,
	})
	buildA1, configured, err := manager.AcquireIfConfigured(ctxA, domain.ScopeBuild, "grok_build_20")
	if err != nil || !configured {
		t.Fatalf("build A1 err=%v configured=%v", err, configured)
	}
	defer buildA1.Release()
	buildA2, _, err := manager.AcquireIfConfigured(ctxA, domain.ScopeBuild, "grok_build_20")
	if err != nil {
		t.Fatal(err)
	}
	defer buildA2.Release()
	buildB, _, err := manager.AcquireIfConfigured(ctxB, domain.ScopeBuild, "grok_build_21")
	if err != nil {
		t.Fatal(err)
	}
	defer buildB.Release()

	if buildA1.ProxyURL != wantProxyA {
		t.Fatalf("buildA1.ProxyURL = %q, want %q", buildA1.ProxyURL, wantProxyA)
	}
	wantProxyB := "socks5://emptysuns-sticky-" + uuidB + ":emptysuns@129.152.5.138:1080"
	if buildB.ProxyURL != wantProxyB {
		t.Fatalf("buildB.ProxyURL = %q, want %q", buildB.ProxyURL, wantProxyB)
	}
	if buildA1.freshTunnel || buildB.freshTunnel {
		t.Fatal("ipv6_sticky must keep freshTunnel=false for keep-alive reuse")
	}
	if buildA1.client != buildA2.client {
		t.Fatal("same UUID did not reuse cached client pool")
	}
	if buildA1.client == buildB.client {
		t.Fatal("distinct UUIDs shared the same client pool")
	}
	if len(buildClientProxies) != 2 {
		t.Fatalf("created %d build clients, want 2", len(buildClientProxies))
	}

	// Bootstrap pre-account request uses dedicated "bootstrap" sticky key.
	bootstrapLease, configured, err := manager.AcquireIfConfigured(context.Background(), domain.ScopeBuild, "bootstrap")
	if err != nil || !configured {
		t.Fatalf("bootstrap acquire err=%v configured=%v", err, configured)
	}
	defer bootstrapLease.Release()
	wantBootstrap := "socks5://emptysuns-sticky-bootstrap:emptysuns@129.152.5.138:1080"
	if bootstrapLease.ProxyURL != wantBootstrap {
		t.Fatalf("bootstrap ProxyURL = %q, want %q", bootstrapLease.ProxyURL, wantBootstrap)
	}

	// EvictStickyUUIDs closes and evicts only uuidA's cached client, leaving uuidB intact.
	manager.EvictStickyUUIDs(uuidA)
	if buildClients[0].closedIdle != 1 {
		t.Fatalf("evicted clientA closedIdle = %d, want 1", buildClients[0].closedIdle)
	}
	if buildClients[1].closedIdle != 0 {
		t.Fatalf("unrelated clientB closedIdle = %d, want 0", buildClients[1].closedIdle)
	}
}

func TestIPv6StickyLazyEnsurerAndFeedbackAndProbeAndClearance(t *testing.T) {
	cipher, err := security.NewCipher("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := cipher.Encrypt("socks5://emptysuns-sticky:emptysuns@129.152.5.138:1080")
	if err != nil {
		t.Fatal(err)
	}
	repo := &ipv6StickyNodeRepo{nodes: map[uint64]domain.Node{
		1: {
			ID: 1, Name: "ipv6-web", Scope: domain.ScopeWeb, Enabled: true,
			ProxyMode: domain.ProxyModeIPv6Sticky, EncryptedProxyURL: encrypted, Health: 1,
		},
	}}
	manager := NewManager(repo, cipher)
	solver := &stubIPv6StickySolver{}
	manager.solver = solver
	manager.UpdateClearanceConfig(ClearanceConfig{Mode: "flaresolverr", FlareSolverrURL: "http://solver", TargetURL: "https://grok.com", Timeout: time.Second})

	const lazyUUID = "11111111-2222-4333-8444-555555555555"
	ensurer := &stubStickyUUIDEnsurer{uuids: map[uint64]string{42: lazyUUID}}
	manager.SetStickyUUIDEnsurer(ensurer)

	// AcquireCredential with empty StickyProxyUUID lazily ensures and caches clearance tagged with stickyUUID.
	lease, err := manager.AcquireCredential(context.Background(), domain.ScopeWeb, accountdomain.Credential{
		ID: 42, Provider: accountdomain.ProviderWeb,
	})
	if err != nil {
		t.Fatalf("lazy ensure AcquireCredential failed: %v", err)
	}
	defer lease.Release()
	wantProxy := "socks5://emptysuns-sticky-" + lazyUUID + ":emptysuns@129.152.5.138:1080"
	if lease.ProxyURL != wantProxy {
		t.Fatalf("lease.ProxyURL = %q, want %q", lease.ProxyURL, wantProxy)
	}
	if len(ensurer.calls) != 1 || ensurer.calls[0] != 42 {
		t.Fatalf("ensurer calls = %v, want [42]", ensurer.calls)
	}

	// EvictStickyUUIDs clears the account's cached clearance as well.
	manager.EvictStickyUUIDs(lazyUUID)
	manager.clearanceMu.Lock()
	remainingClearances := len(manager.clearances)
	manager.clearanceMu.Unlock()
	if remainingClearances != 0 {
		t.Fatalf("remaining clearances after EvictStickyUUIDs = %d, want 0", remainingClearances)
	}

	// FeedbackForScope must NOT cool down or degrade an ipv6_sticky node on 403 or transport errors.
	manager.FeedbackForScope(context.Background(), domain.ScopeWeb, 1, http.StatusForbidden, nil)
	manager.FeedbackForScope(context.Background(), domain.ScopeWeb, 1, 0, errors.New("dial tcp timeout"))
	repo.mu.Lock()
	updatedCount := len(repo.updated)
	repo.mu.Unlock()
	if updatedCount != 0 {
		t.Fatalf("ipv6_sticky node was unexpectedly mutated by FeedbackForScope (%d updates)", updatedCount)
	}

	// RefreshClearance rejects ipv6_sticky node and RefreshDueClearances skips it.
	if err := manager.RefreshClearance(context.Background(), 1); err == nil {
		t.Fatal("RefreshClearance on ipv6_sticky node unexpectedly succeeded")
	}
	solverCallsBefore := len(solver.called)
	if err := manager.RefreshDueClearances(context.Background(), true); err != nil {
		t.Fatalf("RefreshDueClearances failed: %v", err)
	}
	if len(solver.called) != solverCallsBefore {
		t.Fatalf("RefreshDueClearances unexpectedly invoked solver on ipv6_sticky node: %v", solver.called)
	}

	// fixedFallbackNode rejects ipv6_sticky node.
	if _, err := manager.fixedFallbackNode(context.Background(), domain.ScopeWeb, 1); err == nil {
		t.Fatal("fixedFallbackNode unexpectedly accepted ipv6_sticky node")
	}

	// ProbeEgressNode uses dedicated non-default key "egress-probe".
	var probeProxyURLs []string
	var probeMu sync.Mutex
	manager.newBuildClient = func(proxyURL string, _ time.Duration) (requestClient, error) {
		probeMu.Lock()
		probeProxyURLs = append(probeProxyURLs, proxyURL)
		probeMu.Unlock()
		return probeFuncClient(func(req *http.Request) (*http.Response, error) {
			body := "ip=2001:db8::42\n"
			if strings.Contains(req.URL.Host, "1.1.1.1") {
				return nil, errors.New("ipv4 unsupported")
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		}), nil
	}
	probeRes, err := manager.ProbeEgressNode(context.Background(), repo.nodes[1])
	if err != nil {
		t.Fatalf("ProbeEgressNode failed: %v", err)
	}
	if probeRes.Status != domain.ProbeStatusHealthy || probeRes.ExitIP != "2001:db8::42" {
		t.Fatalf("probeRes = %+v", probeRes)
	}
	wantProbeProxy := "socks5://emptysuns-sticky-egress-probe:emptysuns@129.152.5.138:1080"
	if len(probeProxyURLs) != 2 || probeProxyURLs[0] != wantProbeProxy || probeProxyURLs[1] != wantProbeProxy {
		t.Fatalf("probe proxy URLs = %v, want 2x %q", probeProxyURLs, wantProbeProxy)
	}
}

type probeFuncClient func(*http.Request) (*http.Response, error)

func (f probeFuncClient) Do(req *http.Request) (*http.Response, error) { return f(req) }
func (probeFuncClient) CloseIdleConnections()                         {}
