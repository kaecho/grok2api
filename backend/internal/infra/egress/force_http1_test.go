package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	application "github.com/chenyme/grok2api/backend/internal/application/egress"
	accountdomain "github.com/chenyme/grok2api/backend/internal/domain/account"
	domain "github.com/chenyme/grok2api/backend/internal/domain/egress"
	"github.com/chenyme/grok2api/backend/internal/infra/security"
)

func TestWithForceHTTP1Context(t *testing.T) {
	if ForceHTTP1FromContext(nil) {
		t.Fatal("ForceHTTP1FromContext(nil) = true, want false")
	}
	if WithForceHTTP1(nil) != nil {
		t.Fatal("WithForceHTTP1(nil) != nil, want nil")
	}
	base := context.Background()
	if ForceHTTP1FromContext(base) {
		t.Fatal("ForceHTTP1FromContext(background) = true, want false")
	}
	forced := WithForceHTTP1(base)
	if !ForceHTTP1FromContext(forced) {
		t.Fatal("ForceHTTP1FromContext(WithForceHTTP1(ctx)) = false, want true")
	}
	if ForceHTTP1FromContext(base) {
		t.Fatal("base context was mutated")
	}
	child, cancel := context.WithCancel(forced)
	defer cancel()
	if !ForceHTTP1FromContext(child) {
		t.Fatal("derived context lost ForceHTTP1 flag")
	}
}

func TestBuildHTTP1ClientConfigurationAcrossProxyFamilies(t *testing.T) {
	vmess := "vmess://" + base64.RawStdEncoding.EncodeToString([]byte(`{"v":"2","add":"proxy.example","port":"443","id":"123e4567-e89b-12d3-a456-426614174000","aid":"0","scy":"auto","net":"tcp"}`))
	tests := []struct {
		name      string
		proxyURL  string
		envProxy  bool
		httpProxy bool
	}{
		{name: "direct"},
		{name: "environment", envProxy: true, httpProxy: true},
		{name: "http", proxyURL: "http://user:password@127.0.0.1:8080", httpProxy: true},
		{name: "https", proxyURL: "https://proxy.example:8443", httpProxy: true},
		{name: "socks4", proxyURL: "socks4://127.0.0.1:1080"},
		{name: "socks4a", proxyURL: "socks4a://proxy.example:1080"},
		{name: "socks5", proxyURL: "socks5://user:password@127.0.0.1:1080"},
		{name: "socks5h", proxyURL: "socks5h://user:password@proxy.example:1080"},
		{name: "trojan", proxyURL: "trojan://password@proxy.example:443?security=tls&sni=edge.example"},
		{name: "vless", proxyURL: "vless://123e4567-e89b-12d3-a456-426614174000@proxy.example:443?encryption=none&security=tls&sni=edge.example"},
		{name: "ss", proxyURL: "ss://YWVzLTEyOC1nY206c2VjcmV0@proxy.example:8388"},
		{name: "vmess", proxyURL: vmess},
	}

	const timeout = 7 * time.Minute
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var (
				client *http.Client
				err    error
			)
			if tc.envProxy {
				client, err = newBuildEnvironmentHTTP1Client(timeout)
			} else {
				proxyURL := tc.proxyURL
				if proxyURL != "" {
					proxyURL, err = application.NormalizeProxyURL(proxyURL)
					if err != nil {
						t.Fatalf("normalize proxy URL: %v", err)
					}
				}
				client, err = newBuildHTTP1Client(proxyURL, timeout)
			}
			if err != nil {
				t.Fatalf("create HTTP/1.1 build client: %v", err)
			}
			defer client.CloseIdleConnections()

			transport, ok := client.Transport.(*http.Transport)
			if !ok {
				t.Fatalf("transport = %T, want *http.Transport", client.Transport)
			}
			if transport.ForceAttemptHTTP2 {
				t.Fatal("ForceAttemptHTTP2 = true, want false")
			}
			if transport.TLSNextProto == nil || len(transport.TLSNextProto) != 0 {
				t.Fatalf("TLSNextProto = %#v, want non-nil empty map", transport.TLSNextProto)
			}
			if transport.Protocols != nil && transport.Protocols.HTTP2() {
				t.Fatalf("Protocols unexpectedly enables HTTP/2: %v", transport.Protocols)
			}
			if !transport.DisableKeepAlives {
				t.Fatal("DisableKeepAlives = false, want true")
			}
			if transport.MaxIdleConns != 0 || transport.MaxIdleConnsPerHost != 0 {
				t.Fatalf("idle pool limits = (%d, %d), want (0, 0)", transport.MaxIdleConns, transport.MaxIdleConnsPerHost)
			}
			if transport.ResponseHeaderTimeout != timeout {
				t.Fatalf("ResponseHeaderTimeout = %s, want %s", transport.ResponseHeaderTimeout, timeout)
			}
			if transport.TLSHandshakeTimeout != 10*time.Second || transport.ExpectContinueTimeout != time.Second {
				t.Fatalf("timeouts = (tls=%s, expect=%s)", transport.TLSHandshakeTimeout, transport.ExpectContinueTimeout)
			}
			if transport.DialContext == nil {
				t.Fatal("DialContext is nil")
			}
			if (transport.Proxy != nil) != tc.httpProxy {
				t.Fatalf("Proxy configured = %v, want %v", transport.Proxy != nil, tc.httpProxy)
			}
			if client.CheckRedirect == nil || client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
				t.Fatal("CheckRedirect does not return http.ErrUseLastResponse")
			}
		})
	}

	if _, err := newBuildHTTP1Client("ftp://proxy.example:21", timeout); err == nil {
		t.Fatal("unsupported proxy scheme was accepted by newBuildHTTP1Client")
	}
}

func attachTestServerRootCA(client *http.Client, cert *x509.Certificate) {
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	transport := client.Transport.(*http.Transport)
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{RootCAs: pool}
		return
	}
	cloned := transport.TLSClientConfig.Clone()
	cloned.RootCAs = pool
	transport.TLSClientConfig = cloned
}

func TestBuildForceHTTP1EscapesHTTP2PoolOverTLS(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proto", r.Proto)
		w.Header().Set("X-Remote", r.RemoteAddr)
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		_, _ = io.WriteString(w, "chunk-1:")
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		_, _ = io.WriteString(w, r.Proto)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	manager := NewManager(egressRepositoryTestStub{}, nil)
	defer manager.ForgetClearances([]uint64{0})
	manager.newBuildClient = func(proxyURL string, timeout time.Duration) (requestClient, error) {
		client, err := newBuildClient(proxyURL, timeout)
		if err != nil {
			return nil, err
		}
		attachTestServerRootCA(client, server.Certificate())
		return client, nil
	}
	manager.newBuildHTTP1Client = func(proxyURL string, timeout time.Duration) (requestClient, error) {
		client, err := newBuildHTTP1Client(proxyURL, timeout)
		if err != nil {
			return nil, err
		}
		attachTestServerRootCA(client, server.Certificate())
		return client, nil
	}

	type callResult struct {
		proto      string
		remoteAddr string
		body       string
		reused     bool
	}
	doWithLease := func(lease *Lease, reqCtx context.Context) callResult {
		t.Helper()
		var reused atomic.Bool
		tracedCtx := httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				reused.Store(info.Reused)
			},
		})
		req, err := http.NewRequestWithContext(tracedCtx, http.MethodGet, server.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := lease.Do(req)
		if err != nil {
			t.Fatalf("lease.Do failed: %v", err)
		}
		rawBody, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read body failed: %v", err)
		}
		return callResult{
			proto:      resp.Header.Get("X-Proto"),
			remoteAddr: resp.Header.Get("X-Remote"),
			body:       string(rawBody),
			reused:     reused.Load(),
		}
	}

	// 1. Two normal Build requests negotiate HTTP/2 and reuse the pooled connection.
	lease1, err := manager.Acquire(context.Background(), domain.ScopeBuild, "acct-1")
	if err != nil {
		t.Fatal(err)
	}
	res1 := doWithLease(lease1, context.Background())
	lease1.Release()

	lease2, err := manager.Acquire(context.Background(), domain.ScopeBuild, "acct-1")
	if err != nil {
		t.Fatal(err)
	}
	res2 := doWithLease(lease2, context.Background())
	lease2.Release()

	if res1.proto != "HTTP/2.0" || res2.proto != "HTTP/2.0" {
		t.Fatalf("normal Build requests negotiated (%q, %q), want HTTP/2.0", res1.proto, res2.proto)
	}
	if !res2.reused || res2.remoteAddr != res1.remoteAddr {
		t.Fatalf("second normal HTTP/2 request did not reuse pooled conn: res1=%+v res2=%+v", res1, res2)
	}
	if lease1.client != lease2.client {
		t.Fatal("normal Build requests did not share cached HTTP/2 client")
	}

	// 2. Two ForceHTTP1 requests escape the HTTP/2 pool, force HTTP/1.1, and open fresh connections each time.
	forceCtx := WithForceHTTP1(context.Background())
	forceLease1, err := manager.Acquire(forceCtx, domain.ScopeBuild, "acct-1")
	if err != nil {
		t.Fatal(err)
	}
	forceRes1 := doWithLease(forceLease1, forceCtx)
	forceLease1.Release()

	forceLease2, err := manager.Acquire(forceCtx, domain.ScopeBuild, "acct-1")
	if err != nil {
		t.Fatal(err)
	}
	forceRes2 := doWithLease(forceLease2, forceCtx)
	forceLease2.Release()

	if forceRes1.proto != "HTTP/1.1" || forceRes2.proto != "HTTP/1.1" {
		t.Fatalf("ForceHTTP1 requests negotiated (%q, %q), want HTTP/1.1", forceRes1.proto, forceRes2.proto)
	}
	if forceRes1.reused || forceRes2.reused {
		t.Fatalf("ForceHTTP1 reused a pooled connection: forceRes1=%+v forceRes2=%+v", forceRes1, forceRes2)
	}
	if forceRes1.remoteAddr == res1.remoteAddr || forceRes2.remoteAddr == res1.remoteAddr || forceRes1.remoteAddr == forceRes2.remoteAddr {
		t.Fatalf("ForceHTTP1 did not dial distinct TCP connections: h2=%q http1_a=%q http1_b=%q", res1.remoteAddr, forceRes1.remoteAddr, forceRes2.remoteAddr)
	}
	if forceLease1.client == lease1.client || forceLease1.client == forceLease2.client {
		t.Fatal("ForceHTTP1 reused cached or previous client instance")
	}

	// 3. Normal HTTP/2 cached client remains intact and reusable after ForceHTTP1 calls.
	manager.clientMu.RLock()
	cachedCount := len(manager.clients)
	manager.clientMu.RUnlock()
	if cachedCount != 1 {
		t.Fatalf("cached client count = %d, want 1 (ForceHTTP1 must not pollute or evict cache)", cachedCount)
	}

	lease3, err := manager.Acquire(context.Background(), domain.ScopeBuild, "acct-1")
	if err != nil {
		t.Fatal(err)
	}
	res3 := doWithLease(lease3, context.Background())
	if res3.proto != "HTTP/2.0" || !res3.reused || res3.remoteAddr != res1.remoteAddr {
		lease3.Release()
		t.Fatalf("normal HTTP/2 pool was disrupted after ForceHTTP1: res1=%+v res3=%+v", res1, res3)
	}

	// 4. Calling Lease.Do with WithForceHTTP1 on a normal lease also escapes the HTTP/2 pool and reads body cleanly.
	overrideRes := doWithLease(lease3, WithForceHTTP1(context.Background()))
	lease3.Release()
	if overrideRes.proto != "HTTP/1.1" || overrideRes.reused || overrideRes.remoteAddr == res1.remoteAddr || overrideRes.body != "chunk-1:HTTP/1.1" {
		t.Fatalf("Lease.Do ForceHTTP1 override failed: %+v (h2 remote=%q)", overrideRes, res1.remoteAddr)
	}
}

func TestBuildForceHTTP1RoutesThroughProxyWithoutHTTP2(t *testing.T) {
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proto", r.Proto)
		w.Header().Set("X-Remote", r.RemoteAddr)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, r.Proto)
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()

	var connectCount atomic.Int64
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		connectCount.Add(1)
		upstream, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			_ = upstream.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, buf, err := hijacker.Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() {
			defer upstream.Close()
			defer clientConn.Close()
			_, _ = io.Copy(upstream, bufio.NewReader(io.MultiReader(buf, clientConn)))
		}()
		go func() {
			defer upstream.Close()
			defer clientConn.Close()
			_, _ = io.Copy(clientConn, upstream)
		}()
	}))
	defer proxyServer.Close()

	cipher, err := security.NewCipher("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err != nil {
		t.Fatal(err)
	}
	encryptedProxy, err := cipher.Encrypt(proxyServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	repo := &ipv6StickyNodeRepo{nodes: map[uint64]domain.Node{
		1: {
			ID: 1, Name: "fixed-build-proxy", Scope: domain.ScopeBuild, Enabled: true,
			ProxyMode: domain.ProxyModeStandard, EncryptedProxyURL: encryptedProxy, Health: 1,
		},
	}}
	manager := NewManager(repo, cipher)
	defer manager.ForgetClearances([]uint64{1})
	manager.newBuildClient = func(proxyURL string, timeout time.Duration) (requestClient, error) {
		client, err := newBuildClient(proxyURL, timeout)
		if err != nil {
			return nil, err
		}
		attachTestServerRootCA(client, target.Certificate())
		return client, nil
	}
	manager.newBuildHTTP1Client = func(proxyURL string, timeout time.Duration) (requestClient, error) {
		client, err := newBuildHTTP1Client(proxyURL, timeout)
		if err != nil {
			return nil, err
		}
		attachTestServerRootCA(client, target.Certificate())
		return client, nil
	}

	call := func(ctx context.Context) (string, string) {
		t.Helper()
		lease, configured, err := manager.AcquireIfConfigured(ctx, domain.ScopeBuild, "acct-1")
		if err != nil || !configured {
			t.Fatalf("AcquireIfConfigured err=%v configured=%v", err, configured)
		}
		defer lease.Release()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := lease.Do(req)
		if err != nil {
			t.Fatalf("lease.Do failed: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.Header.Get("X-Proto"), resp.Header.Get("X-Remote")
	}

	h2Proto1, h2Remote1 := call(context.Background())
	h2Proto2, h2Remote2 := call(context.Background())
	if h2Proto1 != "HTTP/2.0" || h2Proto2 != "HTTP/2.0" || h2Remote1 != h2Remote2 {
		t.Fatalf("normal proxy Build requests = (%s,%s) (%s,%s), want reused HTTP/2.0", h2Proto1, h2Remote1, h2Proto2, h2Remote2)
	}
	if connectCount.Load() != 1 {
		t.Fatalf("CONNECT count after 2 pooled H2 requests = %d, want 1", connectCount.Load())
	}

	h1Proto1, h1Remote1 := call(WithForceHTTP1(context.Background()))
	h1Proto2, h1Remote2 := call(WithForceHTTP1(context.Background()))
	if h1Proto1 != "HTTP/1.1" || h1Proto2 != "HTTP/1.1" {
		t.Fatalf("ForceHTTP1 proxy Build requests = (%s, %s), want HTTP/1.1", h1Proto1, h1Proto2)
	}
	if h1Remote1 == h2Remote1 || h1Remote2 == h2Remote1 || h1Remote1 == h1Remote2 {
		t.Fatalf("ForceHTTP1 proxy Build requests reused tunnel: h2=%s h1a=%s h1b=%s", h2Remote1, h1Remote1, h1Remote2)
	}
	if connectCount.Load() != 3 {
		t.Fatalf("CONNECT count after 2 ForceHTTP1 requests = %d, want 3", connectCount.Load())
	}

	// Normal pooled HTTP/2 connection is still alive and reused without another CONNECT tunnel.
	h2Proto3, h2Remote3 := call(context.Background())
	if h2Proto3 != "HTTP/2.0" || h2Remote3 != h2Remote1 || connectCount.Load() != 3 {
		t.Fatalf("normal HTTP/2 tunnel after ForceHTTP1: proto=%s remote=%s connects=%d", h2Proto3, h2Remote3, connectCount.Load())
	}
}

func TestBuildForceHTTP1PreservesIPv6StickyResinAndEnvProxyLeases(t *testing.T) {
	cipher, err := security.NewCipher("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err != nil {
		t.Fatal(err)
	}
	encryptedIPv6, err := cipher.Encrypt("socks5://emptysuns-sticky:emptysuns@129.152.5.138:1080")
	if err != nil {
		t.Fatal(err)
	}
	encryptedResin, err := cipher.Encrypt("http://proxy-{account}:secret@127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	encryptedWeb, err := cipher.Encrypt("http://127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}

	repo := &ipv6StickyNodeRepo{nodes: map[uint64]domain.Node{
		1: {
			ID: 1, Name: "ipv6-build", Scope: domain.ScopeBuild, Enabled: true,
			ProxyMode: domain.ProxyModeIPv6Sticky, EncryptedProxyURL: encryptedIPv6, Health: 1,
		},
		2: {
			ID: 2, Name: "resin-build", Scope: domain.ScopeBuild, Enabled: true,
			ProxyMode: domain.ProxyModeStandard, EncryptedProxyURL: encryptedResin, Health: 1,
		},
		3: {
			ID: 3, Name: "web-fixed", Scope: domain.ScopeWeb, Enabled: true,
			ProxyMode: domain.ProxyModeStandard, EncryptedProxyURL: encryptedWeb, Health: 1,
		},
	}}

	manager := NewManager(repo, cipher)
	defer manager.ForgetClearances([]uint64{1})
	manager.UpdateBuildResponseHeaderTimeout(6 * time.Minute)

	var (
		mu             sync.Mutex
		h2Proxies      []string
		h1Proxies      []string
		h1Timeouts     []time.Duration
		h1Clients      []*scriptedRequestClient
		envH2Calls     int
		envH1Calls     int
		envH1Timeouts  []time.Duration
		envH1Clients   []*scriptedRequestClient
		browserProxies []string
	)
	manager.newBuildClient = func(proxyURL string, _ time.Duration) (requestClient, error) {
		mu.Lock()
		h2Proxies = append(h2Proxies, proxyURL)
		mu.Unlock()
		return &scriptedRequestClient{}, nil
	}
	manager.newBuildHTTP1Client = func(proxyURL string, timeout time.Duration) (requestClient, error) {
		client := &scriptedRequestClient{do: func(int, *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}, nil
		}}
		mu.Lock()
		h1Proxies = append(h1Proxies, proxyURL)
		h1Timeouts = append(h1Timeouts, timeout)
		h1Clients = append(h1Clients, client)
		mu.Unlock()
		return client, nil
	}
	manager.newBuildEnvClient = func(time.Duration) (requestClient, error) {
		mu.Lock()
		envH2Calls++
		mu.Unlock()
		return &scriptedRequestClient{}, nil
	}
	manager.newBuildEnvHTTP1Client = func(timeout time.Duration) (requestClient, error) {
		client := &scriptedRequestClient{do: func(int, *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("env-ok")), Header: make(http.Header)}, nil
		}}
		mu.Lock()
		envH1Calls++
		envH1Timeouts = append(envH1Timeouts, timeout)
		envH1Clients = append(envH1Clients, client)
		mu.Unlock()
		return client, nil
	}
	manager.newBrowserClient = func(proxyURL, _ string) (*browserClient, error) {
		mu.Lock()
		browserProxies = append(browserProxies, proxyURL)
		mu.Unlock()
		return &browserClient{}, nil
	}

	// 1. IPv6 sticky Build node preserves per-account sticky UUID (both explicit and lazily ensured).
	const uuidA = "550e8400-e29b-41d4-a716-446655440001"
	const lazyUUID = "11111111-2222-4333-8444-555555555555"
	ensurer := &stubStickyUUIDEnsurer{uuids: map[uint64]string{99: lazyUUID}}
	manager.SetStickyUUIDEnsurer(ensurer)

	ipv6BaseCtx := WithCredential(context.Background(), accountdomain.Credential{
		ID: 20, Provider: accountdomain.ProviderBuild, StickyProxyUUID: uuidA, EgressNodeID: 1,
	})
	normalIPv6Lease, configured, err := manager.AcquireIfConfigured(ipv6BaseCtx, domain.ScopeBuild, "grok_build_20")
	if err != nil || !configured {
		t.Fatalf("normal ipv6 acquire err=%v configured=%v", err, configured)
	}
	defer normalIPv6Lease.Release()

	forceIPv6Lease, configured, err := manager.AcquireIfConfigured(WithForceHTTP1(ipv6BaseCtx), domain.ScopeBuild, "grok_build_20")
	if err != nil || !configured {
		t.Fatalf("force ipv6 acquire err=%v configured=%v", err, configured)
	}
	wantIPv6ProxyA := "socks5://emptysuns-sticky-" + uuidA + ":emptysuns@129.152.5.138:1080"
	if forceIPv6Lease.ProxyURL != wantIPv6ProxyA {
		t.Fatalf("forceIPv6Lease.ProxyURL = %q, want %q", forceIPv6Lease.ProxyURL, wantIPv6ProxyA)
	}
	if forceIPv6Lease.client == normalIPv6Lease.client {
		t.Fatal("forceIPv6Lease shared cached H2 client")
	}
	forceIPv6Lease.Release()
	if h1Clients[0].closedIdle != 1 {
		t.Fatalf("forceIPv6Lease.Release closedIdle = %d, want 1", h1Clients[0].closedIdle)
	}

	// Lazy StickyUUIDEnsurer also resolves under ForceHTTP1.
	lazyCtx := WithForceHTTP1(WithCredential(context.Background(), accountdomain.Credential{
		ID: 99, Provider: accountdomain.ProviderBuild, EgressNodeID: 1,
	}))
	lazyLease, configured, err := manager.AcquireIfConfigured(lazyCtx, domain.ScopeBuild, "grok_build_99")
	if err != nil || !configured {
		t.Fatalf("lazy ipv6 force acquire err=%v configured=%v", err, configured)
	}
	wantLazyProxy := "socks5://emptysuns-sticky-" + lazyUUID + ":emptysuns@129.152.5.138:1080"
	if lazyLease.ProxyURL != wantLazyProxy {
		t.Fatalf("lazyLease.ProxyURL = %q, want %q", lazyLease.ProxyURL, wantLazyProxy)
	}
	lazyLease.Release()

	// 2. Resin {account} Build node preserves rendered per-account proxy URL under ForceHTTP1.
	resinBaseCtx := WithCredential(context.Background(), accountdomain.Credential{
		ID: 42, Provider: accountdomain.ProviderBuild, EgressNodeID: 2,
	})
	normalResinLease, configured, err := manager.AcquireIfConfigured(resinBaseCtx, domain.ScopeBuild, "grok_build_42")
	if err != nil || !configured {
		t.Fatalf("normal resin acquire err=%v configured=%v", err, configured)
	}
	defer normalResinLease.Release()

	forceResinLease, configured, err := manager.AcquireIfConfigured(WithForceHTTP1(resinBaseCtx), domain.ScopeBuild, "grok_build_42")
	if err != nil || !configured {
		t.Fatalf("force resin acquire err=%v configured=%v", err, configured)
	}
	wantResinProxy := "http://proxy-grok_build_42:secret@127.0.0.1:8080"
	if forceResinLease.ProxyURL != wantResinProxy {
		t.Fatalf("forceResinLease.ProxyURL = %q, want %q", forceResinLease.ProxyURL, wantResinProxy)
	}
	forceResinLease.Release()

	if len(h2Proxies) != 2 || h2Proxies[0] != wantIPv6ProxyA || h2Proxies[1] != wantResinProxy {
		t.Fatalf("h2Proxies = %v", h2Proxies)
	}
	if len(h1Proxies) != 3 || h1Proxies[0] != wantIPv6ProxyA || h1Proxies[1] != wantLazyProxy || h1Proxies[2] != wantResinProxy {
		t.Fatalf("h1Proxies = %v", h1Proxies)
	}
	for i, timeout := range h1Timeouts {
		if timeout != 6*time.Minute {
			t.Fatalf("h1Timeouts[%d] = %s, want 6m", i, timeout)
		}
	}

	// 3. Direct environment-proxy lease respects isolation toggle and routes ForceHTTP1 to newBuildEnvHTTP1Client.
	disabledLease, configured, err := manager.AcquireBuildEnvironmentDirectIfIsolated(WithForceHTTP1(context.Background()), "1")
	if err != nil || configured || disabledLease != nil || envH1Calls != 0 {
		t.Fatalf("disabled isolation with ForceHTTP1: lease=%v configured=%v err=%v envH1Calls=%d", disabledLease, configured, err, envH1Calls)
	}

	manager.UpdateAccountIsolatedConnections(true)
	envBaseCtx := WithAccountIdentity(context.Background(), "grok_build_7")
	envNormalLease, configured, err := manager.AcquireBuildEnvironmentDirectIfIsolated(envBaseCtx, "7")
	if err != nil || !configured {
		t.Fatalf("normal env isolated acquire err=%v configured=%v", err, configured)
	}
	defer envNormalLease.Release()

	envForceLease, configured, err := manager.AcquireBuildEnvironmentDirectIfIsolated(WithForceHTTP1(envBaseCtx), "7")
	if err != nil || !configured {
		t.Fatalf("force env isolated acquire err=%v configured=%v", err, configured)
	}
	if envForceLease.client == envNormalLease.client {
		t.Fatal("envForceLease shared pooled env H2 client")
	}
	envForceLease.Release()
	if envH2Calls != 1 || envH1Calls != 1 || envH1Timeouts[0] != 6*time.Minute || envH1Clients[0].closedIdle != 1 {
		t.Fatalf("env client stats: h2=%d h1=%d timeouts=%v closed=%d", envH2Calls, envH1Calls, envH1Timeouts, envH1Clients[0].closedIdle)
	}

	// Also verify Lease.Do with WithForceHTTP1 on an env-proxy lease uses newBuildEnvHTTP1Client (not regular newBuildHTTP1Client).
	envReq, err := http.NewRequestWithContext(WithForceHTTP1(context.Background()), http.MethodGet, "https://example.invalid", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := envNormalLease.Do(envReq)
	if err != nil {
		t.Fatalf("envNormalLease.Do(ForceHTTP1) failed: %v", err)
	}
	_ = resp.Body.Close()
	if envH1Calls != 2 || len(h1Proxies) != 3 {
		t.Fatalf("envNormalLease.Do(ForceHTTP1) routed wrong factory: envH1Calls=%d h1Proxies=%d", envH1Calls, len(h1Proxies))
	}

	// 4. Non-Build scopes (ScopeWeb) ignore ForceHTTP1 and stay on browser clients.
	webLease, configured, err := manager.AcquireIfConfigured(WithForceHTTP1(context.Background()), domain.ScopeWeb, "web-1")
	if err != nil || !configured {
		t.Fatalf("ScopeWeb acquire with ForceHTTP1 failed: err=%v configured=%v", err, configured)
	}
	webLease.Release()
	if len(browserProxies) != 1 || len(h1Proxies) != 3 {
		t.Fatalf("ScopeWeb did not ignore ForceHTTP1: browser=%d h1=%d", len(browserProxies), len(h1Proxies))
	}
}

func TestBuildForceHTTP1EnvironmentDirectEscapesHTTP2OverTLS(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proto", r.Proto)
		w.Header().Set("X-Remote", r.RemoteAddr)
		w.WriteHeader(http.StatusOK)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	manager := NewManager(egressRepositoryTestStub{}, nil)
	defer manager.ForgetClearances([]uint64{0})
	manager.UpdateAccountIsolatedConnections(true)
	manager.newBuildEnvClient = func(timeout time.Duration) (requestClient, error) {
		client, err := newBuildEnvironmentClient(timeout)
		if err != nil {
			return nil, err
		}
		attachTestServerRootCA(client, server.Certificate())
		return client, nil
	}
	manager.newBuildEnvHTTP1Client = func(timeout time.Duration) (requestClient, error) {
		client, err := newBuildEnvironmentHTTP1Client(timeout)
		if err != nil {
			return nil, err
		}
		attachTestServerRootCA(client, server.Certificate())
		return client, nil
	}

	call := func(ctx context.Context) (string, string, bool) {
		t.Helper()
		lease, configured, err := manager.AcquireBuildEnvironmentDirectIfIsolated(ctx, "acct-env")
		if err != nil || !configured {
			t.Fatalf("AcquireBuildEnvironmentDirectIfIsolated err=%v configured=%v", err, configured)
		}
		defer lease.Release()
		var reused atomic.Bool
		tracedCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) },
		})
		req, err := http.NewRequestWithContext(tracedCtx, http.MethodGet, server.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := lease.Do(req)
		if err != nil {
			t.Fatalf("lease.Do failed: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.Header.Get("X-Proto"), resp.Header.Get("X-Remote"), reused.Load()
	}

	baseCtx := WithAccountIdentity(context.Background(), "grok_build_env_1")
	p1, r1, _ := call(baseCtx)
	p2, r2, reused2 := call(baseCtx)
	if p1 != "HTTP/2.0" || p2 != "HTTP/2.0" || !reused2 || r1 != r2 {
		t.Fatalf("normal env-proxy direct requests: (%s,%s) (%s,%s,reused=%v)", p1, r1, p2, r2, reused2)
	}

	fp1, fr1, freused1 := call(WithForceHTTP1(baseCtx))
	fp2, fr2, freused2 := call(WithForceHTTP1(baseCtx))
	if fp1 != "HTTP/1.1" || fp2 != "HTTP/1.1" || freused1 || freused2 {
		t.Fatalf("ForceHTTP1 env-proxy direct requests: (%s,reused=%v) (%s,reused=%v)", fp1, freused1, fp2, freused2)
	}
	if fr1 == r1 || fr2 == r1 || fr1 == fr2 {
		t.Fatalf("ForceHTTP1 env-proxy direct reused connection: h2=%s h1a=%s h1b=%s", r1, fr1, fr2)
	}
}

func TestBuildForceHTTP1RoutesIPv6StickyThroughSOCKS5AuthWithoutHTTP2(t *testing.T) {
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proto", r.Proto)
		w.Header().Set("X-Remote", r.RemoteAddr)
		w.WriteHeader(http.StatusOK)
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var (
		authMu    sync.Mutex
		usernames []string
		wg        sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				user, _ := serveSOCKS5AuthTunnel(c)
				if user != "" {
					authMu.Lock()
					usernames = append(usernames, user)
					authMu.Unlock()
				}
			}(conn)
		}
	}()

	cipher, err := security.NewCipher("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err != nil {
		t.Fatal(err)
	}
	encryptedProxy, err := cipher.Encrypt("socks5://emptysuns-sticky:emptysuns@" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	repo := &ipv6StickyNodeRepo{nodes: map[uint64]domain.Node{
		1: {
			ID: 1, Name: "ipv6-sticky-build", Scope: domain.ScopeBuild, Enabled: true,
			ProxyMode: domain.ProxyModeIPv6Sticky, EncryptedProxyURL: encryptedProxy, Health: 1,
		},
	}}
	manager := NewManager(repo, cipher)
	manager.newBuildClient = func(proxyURL string, timeout time.Duration) (requestClient, error) {
		client, err := newBuildClient(proxyURL, timeout)
		if err != nil {
			return nil, err
		}
		attachTestServerRootCA(client, target.Certificate())
		return client, nil
	}
	manager.newBuildHTTP1Client = func(proxyURL string, timeout time.Duration) (requestClient, error) {
		client, err := newBuildHTTP1Client(proxyURL, timeout)
		if err != nil {
			return nil, err
		}
		attachTestServerRootCA(client, target.Certificate())
		return client, nil
	}

	const uuidA = "550e8400-e29b-41d4-a716-446655440001"
	credCtx := WithCredential(context.Background(), accountdomain.Credential{
		ID: 50, Provider: accountdomain.ProviderBuild, StickyProxyUUID: uuidA,
	})

	call := func(ctx context.Context) (string, string) {
		t.Helper()
		lease, configured, err := manager.AcquireIfConfigured(ctx, domain.ScopeBuild, "grok_build_50")
		if err != nil || !configured {
			t.Fatalf("AcquireIfConfigured err=%v configured=%v", err, configured)
		}
		defer lease.Release()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := lease.Do(req)
		if err != nil {
			t.Fatalf("lease.Do failed: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.Header.Get("X-Proto"), resp.Header.Get("X-Remote")
	}

	h2Proto, h2Remote := call(credCtx)
	h1Proto, h1Remote := call(WithForceHTTP1(credCtx))
	manager.ForgetClearances([]uint64{1})
	_ = listener.Close()
	target.Close()
	wg.Wait()

	if h2Proto != "HTTP/2.0" {
		t.Fatalf("normal ipv6_sticky proto = %q, want HTTP/2.0", h2Proto)
	}
	if h1Proto != "HTTP/1.1" {
		t.Fatalf("ForceHTTP1 ipv6_sticky proto = %q, want HTTP/1.1", h1Proto)
	}
	if h1Remote == h2Remote {
		t.Fatalf("ForceHTTP1 ipv6_sticky reused H2 SOCKS5 tunnel: %q", h1Remote)
	}
	wantUser := "emptysuns-sticky-" + uuidA
	authMu.Lock()
	defer authMu.Unlock()
	if len(usernames) != 2 || usernames[0] != wantUser || usernames[1] != wantUser {
		t.Fatalf("SOCKS5 usernames = %v, want 2x %q", usernames, wantUser)
	}
}

func serveSOCKS5AuthTunnel(connection net.Conn) (string, error) {
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	var greeting [2]byte
	if _, err := io.ReadFull(connection, greeting[:]); err != nil {
		return "", err
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(connection, methods); err != nil {
		return "", err
	}
	// Require RFC 1929 username/password auth (method 2).
	if _, err := connection.Write([]byte{5, 2}); err != nil {
		return "", err
	}
	var authHeader [2]byte
	if _, err := io.ReadFull(connection, authHeader[:]); err != nil {
		return "", err
	}
	userBytes := make([]byte, int(authHeader[1]))
	if _, err := io.ReadFull(connection, userBytes); err != nil {
		return "", err
	}
	var passLen [1]byte
	if _, err := io.ReadFull(connection, passLen[:]); err != nil {
		return "", err
	}
	passBytes := make([]byte, int(passLen[0]))
	if _, err := io.ReadFull(connection, passBytes); err != nil {
		return "", err
	}
	if _, err := connection.Write([]byte{1, 0}); err != nil {
		return "", err
	}

	var header [4]byte
	if _, err := io.ReadFull(connection, header[:]); err != nil {
		return string(userBytes), err
	}
	host, err := readSOCKS5Host(connection, header[3])
	if err != nil {
		return string(userBytes), err
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(connection, portBuf[:]); err != nil {
		return string(userBytes), err
	}
	port := int(portBuf[0])<<8 | int(portBuf[1])
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		return string(userBytes), err
	}
	defer upstream.Close()
	_ = upstream.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := connection.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return string(userBytes), err
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(upstream, connection)
		close(done)
	}()
	_, _ = io.Copy(connection, upstream)
	<-done
	return string(userBytes), nil
}
