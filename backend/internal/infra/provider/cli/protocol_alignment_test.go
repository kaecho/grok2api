package cli

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/google/uuid"
	"github.com/klauspost/compress/zstd"

	"github.com/chenyme/grok2api/backend/internal/domain/account"
	modeldomain "github.com/chenyme/grok2api/backend/internal/domain/model"
	"github.com/chenyme/grok2api/backend/internal/infra/config"
	infraegress "github.com/chenyme/grok2api/backend/internal/infra/egress"
	"github.com/chenyme/grok2api/backend/internal/infra/provider"
	"github.com/chenyme/grok2api/backend/internal/infra/provider/conversation"
	"github.com/chenyme/grok2api/backend/internal/infra/security"
)

func newAlignmentTestAdapter(t *testing.T, cfg Config) (*Adapter, string) {
	t.Helper()
	cipher, err := security.NewCipher(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := cipher.Encrypt("access-token")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://cli-chat-proxy.grok.com/v1"
	}
	if cfg.FallbackBaseURL == "" {
		cfg.FallbackBaseURL = "https://api.x.ai/v1"
	}
	if cfg.ClientVersion == "" {
		cfg.ClientVersion = "1.0.60"
	}
	if cfg.ClientIdentifier == "" {
		cfg.ClientIdentifier = "grok-shell"
	}
	if cfg.TokenAuth == "" {
		cfg.TokenAuth = "xai-grok-cli"
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = "grok-shell/1.0.60 (linux; x86_64)"
	}
	return NewAdapter(cfg, cipher), encrypted
}

// Item 1: OAuth User-Agent across device start, device poll, and refresh.
func TestOAuthRequestsAlwaysSendConfiguredUserAgent(t *testing.T) {
	const customUA = "grok-shell/1.0.88 (linux; x86_64)"
	var seen []struct {
		path    string
		ua      string
		version string
		surface string
	}
	adapter, encrypted := newAlignmentTestAdapter(t, Config{
		ClientVersion: "1.0.88",
		UserAgent:     customUA,
	})
	adapter.http.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		seen = append(seen, struct {
			path    string
			ua      string
			version string
			surface string
		}{
			path:    request.URL.Path,
			ua:      request.Header.Get("User-Agent"),
			version: request.Header.Get("x-grok-client-version"),
			surface: request.Header.Get("x-grok-client-surface"),
		})
		switch request.URL.Path {
		case "/oauth2/device/code":
			return oauthResponse(http.StatusOK, `{"device_code":"dev-1","user_code":"ABCD-EFGH","verification_uri":"https://auth.x.ai/activate","interval":5,"expires_in":1800}`), nil
		case "/oauth2/token":
			return oauthResponse(http.StatusOK, `{"access_token":"tok-1","refresh_token":"rt-2","expires_in":3600}`), nil
		default:
			t.Fatalf("unexpected oauth path: %s", request.URL.Path)
			return nil, nil
		}
	})

	if _, err := adapter.StartDeviceAuthorization(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.PollDeviceAuthorization(context.Background(), "dev-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.RefreshCredential(context.Background(), account.Credential{EncryptedRefreshToken: encrypted}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 3 {
		t.Fatalf("seen = %d, want 3", len(seen))
	}
	for i, item := range seen {
		if item.ua != customUA {
			t.Fatalf("call %d (%s) User-Agent = %q, want %q", i, item.path, item.ua, customUA)
		}
		if strings.HasPrefix(item.ua, "Go-http-client") {
			t.Fatalf("call %d leaked Go default UA: %q", i, item.ua)
		}
	}
	// Device start and poll carry device headers; refresh does not.
	if seen[0].version != "1.0.88" || seen[0].surface != deviceClientSurface {
		t.Fatalf("device start headers = %+v", seen[0])
	}
	if seen[1].version != "1.0.88" || seen[1].surface != deviceClientSurface {
		t.Fatalf("device poll headers = %+v", seen[1])
	}
	if seen[2].version != "" || seen[2].surface != "" {
		t.Fatalf("refresh must not send device headers: %+v", seen[2])
	}

	// Empty config UA must fall back to RecommendedBuildUserAgent, never Go-http-client.
	fallbackClient := newOAuthClient(&http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Header.Get("User-Agent") != config.RecommendedBuildUserAgent {
			t.Fatalf("fallback OAuth User-Agent = %q, want %q", request.Header.Get("User-Agent"), config.RecommendedBuildUserAgent)
		}
		return oauthResponse(http.StatusOK, `{"access_token":"tok","expires_in":3600}`), nil
	})}, nil, nil)
	if _, err := fallbackClient.refresh(context.Background(), "rt"); err != nil {
		t.Fatal(err)
	}
}

// Item 2: Per-account deterministic UUIDv5 x-grok-agent-id and Video x-grok-session-id.
func TestPerAccountDeterministicAgentIDPrecedenceAndRestartStability(t *testing.T) {
	firstAdapter := NewAdapter(Config{}, nil)
	secondAdapter := NewAdapter(Config{}, nil)

	byUserID := account.Credential{ID: 42, UserID: "usr_abc", Email: "a@example.com"}
	wantUserID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("xai:grok-build:agent-id:usr_abc")).String()
	if got := firstAdapter.grokAgentID(byUserID); got != wantUserID {
		t.Fatalf("UserID agent id = %q, want %q", got, wantUserID)
	}
	if got := secondAdapter.grokAgentID(byUserID); got != wantUserID {
		t.Fatalf("UserID agent id not stable across restart: %q != %q", got, wantUserID)
	}

	byAcctID := account.Credential{ID: 77, Email: "b@example.com"}
	wantAcctID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("xai:grok-build:agent-id:acct:77")).String()
	if got := firstAdapter.grokAgentID(byAcctID); got != wantAcctID || secondAdapter.grokAgentID(byAcctID) != wantAcctID {
		t.Fatalf("acct ID agent id = %q, want %q", got, wantAcctID)
	}

	byEmail := account.Credential{Email: "only-email@example.com"}
	wantEmail := uuid.NewSHA1(uuid.NameSpaceOID, []byte("xai:grok-build:agent-id:only-email@example.com")).String()
	if got := firstAdapter.grokAgentID(byEmail); got != wantEmail || secondAdapter.grokAgentID(byEmail) != wantEmail {
		t.Fatalf("email agent id = %q, want %q", got, wantEmail)
	}

	anonymous := account.Credential{}
	if got := firstAdapter.grokAgentID(anonymous); got != firstAdapter.agentID || got == "" {
		t.Fatalf("anonymous fallback agent id = %q, want %q", got, firstAdapter.agentID)
	}
	if wantUserID == wantAcctID || wantAcctID == wantEmail {
		t.Fatal("distinct accounts collided on x-grok-agent-id")
	}
}

func TestVideoCreateSendsPerJobSessionIDAcrossPrimaryAndXAIFallback(t *testing.T) {
	adapter, encrypted := newAlignmentTestAdapter(t, Config{})
	adapter.SetVideoUploadIssuer(&uploadIssuerStub{url: "https://public.example/v1/media/uploads/tok", assetID: "vid_session"})
	var primarySessionID, xaiSessionID, xaiPollSessionID string
	adapter.http.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Header.Get("User-Agent") != "xai-grok-build/1.0.60" {
			t.Fatalf("%s %s User-Agent = %q, want xai-grok-build/1.0.60", request.Method, request.URL, request.Header.Get("User-Agent"))
		}
		if request.Header.Get("x-grok-client-mode") != "" || request.Header.Get("Accept") != "" {
			t.Fatalf("%s %s unexpected video headers: mode=%q accept=%q", request.Method, request.URL, request.Header.Get("x-grok-client-mode"), request.Header.Get("Accept"))
		}
		if request.Method == http.MethodPost {
			if request.URL.Host == "cli-chat-proxy.grok.com" {
				primarySessionID = request.Header.Get("x-grok-session-id")
				return jsonResponse(http.StatusForbidden, `{"error":"forbidden"}`, request), nil
			}
			if request.URL.Host == "api.x.ai" {
				xaiSessionID = request.Header.Get("x-grok-session-id")
				return jsonResponse(http.StatusOK, `{"request_id":"job_1"}`, request), nil
			}
		}
		if request.Header.Get("x-grok-model-override") != "" {
			t.Fatalf("video poll unexpectedly sent x-grok-model-override=%q", request.Header.Get("x-grok-model-override"))
		}
		xaiPollSessionID = request.Header.Get("x-grok-session-id")
		return jsonResponse(http.StatusOK, `{"status":"done"}`, request), nil
	})
	_, err := adapter.GenerateVideo(context.Background(), provider.VideoRequest{
		Credential: account.Credential{ID: 10, Provider: account.ProviderBuild, EncryptedAccessToken: encrypted, BuildSuperEntitled: true},
		JobID:      "video_job_session_1",
		Prompt:     "waves",
		Duration:   6,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, parseErr := uuid.Parse(primarySessionID); parseErr != nil {
		t.Fatalf("primary video x-grok-session-id invalid UUID: %q (%v)", primarySessionID, parseErr)
	}
	if xaiSessionID != primarySessionID || xaiPollSessionID != primarySessionID {
		t.Fatalf("video session IDs mismatch: primary=%q xaiCreate=%q xaiPoll=%q", primarySessionID, xaiSessionID, xaiPollSessionID)
	}
}

// Item 3: Plane-scoped proxy headers (X-XAI-Token-Auth, x-authenticateresponse, x-userid, x-email).
func TestPlaneScopedProxyHeadersOmittedOnDirectXAI(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		primary  string
		fallback string
		want     bool
	}{
		{name: "default cli-chat-proxy", target: "https://cli-chat-proxy.grok.com/v1/responses", primary: "https://cli-chat-proxy.grok.com/v1", fallback: "https://api.x.ai/v1", want: true},
		{name: "direct api.x.ai", target: "https://api.x.ai/v1/responses", primary: "https://cli-chat-proxy.grok.com/v1", fallback: "https://api.x.ai/v1", want: false},
		{name: "subdomain api.x.ai", target: "https://us.api.x.ai/v1/responses", primary: "https://cli-chat-proxy.grok.com/v1", fallback: "https://api.x.ai/v1", want: false},
		{name: "custom primary proxy", target: "https://proxy.example.com/v1/responses", primary: "https://proxy.example.com/v1", fallback: "https://api.x.ai/v1", want: true},
		{name: "custom fallback xai.test", target: "https://xai.test/v1/responses", primary: "https://primary.test/v1", fallback: "https://xai.test/v1", want: false},
		{name: "primary configured to api.x.ai", target: "https://api.x.ai/v1/responses", primary: "https://api.x.ai/v1", fallback: "https://api.x.ai/v1", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isProxyPlaneURL(tc.target, tc.primary, tc.fallback); got != tc.want {
				t.Fatalf("isProxyPlaneURL(%q) = %v, want %v", tc.target, got, tc.want)
			}
		})
	}

	adapter, encrypted := newAlignmentTestAdapter(t, Config{})
	adapter.SetVideoUploadIssuer(&uploadIssuerStub{url: "https://public.example/v1/media/uploads/tok", assetID: "vid_xai"})
	cred := account.Credential{
		ID: 12, Provider: account.ProviderBuild, UserID: "user-42", Email: "u@example.com",
		EncryptedAccessToken: encrypted, BuildSuperEntitled: true,
	}

	var primaryTrace, xaiTrace, xaiVideoCreate, xaiVideoPoll http.Header
	adapter.http.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch {
		case request.URL.Host == "cli-chat-proxy.grok.com" && request.URL.Path == "/v1/responses":
			primaryTrace = request.Header.Clone()
			return jsonResponse(http.StatusForbidden, `{"error":"forbidden"}`, request), nil
		case request.URL.Host == "api.x.ai" && request.URL.Path == "/v1/responses":
			xaiTrace = request.Header.Clone()
			return jsonResponse(http.StatusOK, `{"id":"resp_xai","output":[]}`, request), nil
		case request.URL.Host == "api.x.ai" && request.URL.Path == "/v1/videos/generations":
			xaiVideoCreate = request.Header.Clone()
			return jsonResponse(http.StatusOK, `{"request_id":"vid_1"}`, request), nil
		case request.URL.Host == "api.x.ai" && request.URL.Path == "/v1/videos/vid_1":
			xaiVideoPoll = request.Header.Clone()
			return jsonResponse(http.StatusOK, `{"status":"done"}`, request), nil
		default:
			t.Fatalf("unexpected request: %s %s", request.Method, request.URL)
			return nil, nil
		}
	})

	resp, err := adapter.ForwardResponse(context.Background(), provider.ResponseResourceRequest{
		Credential: cred, Method: http.MethodPost, Path: "/responses", Model: "grok-4.5",
		Body: []byte(`{"model":"grok-4.5","input":"hi"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	if primaryTrace.Get("X-XAI-Token-Auth") != "xai-grok-cli" || primaryTrace.Get("x-authenticateresponse") != "authenticate-response" {
		t.Fatalf("primary proxy missing proxy headers: %#v", primaryTrace)
	}
	for _, forbidden := range []string{"X-XAI-Token-Auth", "x-authenticateresponse", "x-userid", "x-email"} {
		if xaiTrace.Get(forbidden) != "" {
			t.Fatalf("direct api.x.ai fallback leaked %s=%q", forbidden, xaiTrace.Get(forbidden))
		}
	}

	xaiCred := cred
	xaiCred.BuildRouteMode = account.BuildRouteXAI
	if _, err := adapter.GenerateVideo(context.Background(), provider.VideoRequest{
		Credential: xaiCred, JobID: "vid_job_xai", Prompt: "waves", Duration: 6,
	}); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"X-XAI-Token-Auth", "x-authenticateresponse", "x-userid", "x-email"} {
		if xaiVideoCreate.Get(forbidden) != "" {
			t.Fatalf("XAI video create leaked %s=%q", forbidden, xaiVideoCreate.Get(forbidden))
		}
		if xaiVideoPoll.Get(forbidden) != "" {
			t.Fatalf("XAI video poll leaked %s=%q", forbidden, xaiVideoPoll.Get(forbidden))
		}
	}
}

// Item 4: Streaming doom-loop check headers and response.doom_loop_check SSE tolerance.
func TestDoomLoopCheckHeadersOnlyOnStreamingResponses(t *testing.T) {
	adapter, encrypted := newAlignmentTestAdapter(t, Config{})
	cases := []struct {
		name      string
		method    string
		path      string
		streaming bool
		want      bool
	}{
		{name: "streaming POST /responses", method: http.MethodPost, path: "/responses", streaming: true, want: true},
		{name: "non-streaming POST /responses", method: http.MethodPost, path: "/responses", streaming: false, want: false},
		{name: "POST /responses/compact", method: http.MethodPost, path: "/responses/compact", streaming: true, want: false},
		{name: "GET /responses/{id}", method: http.MethodGet, path: "/responses/resp_1", streaming: true, want: false},
		{name: "DELETE /responses/{id}", method: http.MethodDelete, path: "/responses/resp_1", streaming: true, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotDoom, gotExact, gotAcceptEncoding string
			adapter.http.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
				gotDoom = request.Header.Get("x-grok-doom-loop-check")
				gotExact = request.Header.Get("x-grok-exact-repetition-check")
				gotAcceptEncoding = request.Header.Get("Accept-Encoding")
				return &http.Response{
					StatusCode: http.StatusOK, Status: "200 OK",
					Header: http.Header{"Content-Type": []string{"text/event-stream"}},
					Body:   io.NopCloser(strings.NewReader("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[]}}\n\n")),
				}, nil
			})
			var body []byte
			if tc.method == http.MethodPost {
				body = []byte(`{"model":"grok-4.5","input":"hi"}`)
			}
			resp, err := adapter.ForwardResponse(context.Background(), provider.ResponseResourceRequest{
				Credential: account.Credential{ID: 1, EncryptedAccessToken: encrypted},
				Method:     tc.method, Path: tc.path, Model: "grok-4.5",
				Body: body, Streaming: tc.streaming,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if gotAcceptEncoding != "gzip, br, deflate" {
				t.Fatalf("Accept-Encoding = %q, want gzip, br, deflate", gotAcceptEncoding)
			}
			if tc.want {
				if gotDoom != "1024" || gotExact != "64" {
					t.Fatalf("doom loop headers = (%q, %q), want (1024, 64)", gotDoom, gotExact)
				}
			} else if gotDoom != "" || gotExact != "" {
				t.Fatalf("unexpected doom loop headers = (%q, %q)", gotDoom, gotExact)
			}
		})
	}
}

func TestDoomLoopCheckSSEIgnoredCleanlyAcrossConsumers(t *testing.T) {
	ssePayload := strings.Join([]string{
		"event: response.doom_loop_check",
		`data: {"type":"response.doom_loop_check","doom_loop_check":{"triggers":["tail_repetition:4@thinking"]}}`,
		"",
		`data: {"type":"response.doom_loop_check","doom_loop_check":{"triggers":["exact_repetition:64x3@thinking"]}}`,
		"",
		"event: response.output_text.delta",
		`data: {"type":"response.output_text.delta","delta":"hello"}`,
		"",
		"event: response.completed",
		`data: {"type":"response.completed","response":{"id":"resp_1","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hello"}]}]}}`,
		"",
		"",
	}, "\n")

	// 1. responses_response.go strips response.doom_loop_check cleanly (both nil and non-nil toolCompatibility).
	var nilCompat *responsesToolCompatibility
	stripped, err := io.ReadAll(nilCompat.normalizeResponseStream(io.NopCloser(strings.NewReader(ssePayload))))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stripped), "doom_loop_check") || !strings.Contains(string(stripped), `"delta":"hello"`) {
		t.Fatalf("normalizeResponseStream output = %s", stripped)
	}

	// 2. responses_compaction_forward.go ignores response.doom_loop_check cleanly.
	sample, err := parseGatewayCompactionStream([]byte(ssePayload))
	if err != nil || sample.summary != "hello" {
		t.Fatalf("parseGatewayCompactionStream = (%+v, %v)", sample, err)
	}

	// 3. semantic_streamidle.go ignores response.doom_loop_check without resetting idle clock.
	var detector buildSSEActivityDetector
	if detector.Observe([]byte("event: response.doom_loop_check\ndata: {\"type\":\"response.doom_loop_check\"}\n\n")) {
		t.Fatal("response.doom_loop_check must not count as active generation")
	}
	if !detector.Observe([]byte("event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\n\n")) {
		t.Fatal("output_text.delta should still count as active generation")
	}
}

// Item 5: Full response decompression (gzip, br, deflate zlib & raw flate) + closing + no Idempotency-Key.
type trackingReadCloser struct {
	io.Reader
	closed atomic.Bool
}

func (r *trackingReadCloser) Close() error {
	r.closed.Store(true)
	return nil
}

func TestDecodeCompressedResponseSupportsGzipBrotliDeflateAndRawFlate(t *testing.T) {
	const wantText = "event: response.output_text.delta\ndata: {\"delta\":\"hello compressed world\"}\n\n"

	encodeGzip := func(s string) []byte {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, _ = w.Write([]byte(s))
		_ = w.Close()
		return buf.Bytes()
	}
	encodeBrotli := func(s string) []byte {
		var buf bytes.Buffer
		w := brotli.NewWriter(&buf)
		_, _ = w.Write([]byte(s))
		_ = w.Close()
		return buf.Bytes()
	}
	encodeZlib := func(s string) []byte {
		var buf bytes.Buffer
		w := zlib.NewWriter(&buf)
		_, _ = w.Write([]byte(s))
		_ = w.Close()
		return buf.Bytes()
	}
	encodeRawFlate := func(s string) []byte {
		var buf bytes.Buffer
		w, err := flate.NewWriter(&buf, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(s))
		_ = w.Close()
		return buf.Bytes()
	}

	tests := []struct {
		name     string
		encoding string
		payload  []byte
	}{
		{name: "gzip", encoding: "gzip", payload: encodeGzip(wantText)},
		{name: "br", encoding: "br", payload: encodeBrotli(wantText)},
		{name: "deflate RFC 1950 zlib", encoding: "deflate", payload: encodeZlib(wantText)},
		{name: "deflate RFC 1951 raw flate", encoding: "deflate", payload: encodeRawFlate(wantText)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rawBody := &trackingReadCloser{Reader: bytes.NewReader(tc.payload)}
			resp := &http.Response{
				StatusCode:    http.StatusOK,
				Header:        http.Header{"Content-Encoding": []string{tc.encoding}, "Content-Length": []string{"1234"}},
				ContentLength: 1234,
				Body:          rawBody,
			}
			if err := decodeCompressedResponse(resp); err != nil {
				t.Fatalf("decodeCompressedResponse(%s): %v", tc.encoding, err)
			}
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read decoded body: %v", err)
			}
			if err := resp.Body.Close(); err != nil {
				t.Fatalf("close decoded body: %v", err)
			}
			if string(got) != wantText {
				t.Fatalf("decoded = %q, want %q", got, wantText)
			}
			if !rawBody.closed.Load() {
				t.Fatal("underlying response body was not closed")
			}
			if resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("Content-Length") != "" || resp.ContentLength != -1 {
				t.Fatalf("headers not cleaned: %#v contentLength=%d", resp.Header, resp.ContentLength)
			}
		})
	}
}

func TestDoResponseRequestOmitsIdempotencyKeyHeader(t *testing.T) {
	adapter, encrypted := newAlignmentTestAdapter(t, Config{})
	var seenHeader http.Header
	adapter.http.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		seenHeader = request.Header.Clone()
		return jsonResponse(http.StatusOK, `{"id":"resp_1","output":[]}`, request), nil
	})
	resp, err := adapter.ForwardResponse(context.Background(), provider.ResponseResourceRequest{
		Credential:    account.Credential{ID: 1, EncryptedAccessToken: encrypted},
		Method:        http.MethodPost,
		Path:          "/responses",
		Model:         "grok-4.5",
		IdempotencyID: "internal-idem-token",
		Body:          []byte(`{"model":"grok-4.5","input":"hi"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if seenHeader.Get("Idempotency-Key") != "" {
		t.Fatalf("unexpected Idempotency-Key header on Build wire: %q", seenHeader.Get("Idempotency-Key"))
	}
}

// Item 6: Outbound Zstd request-body compression + /v1/settings probe cache + XAI fallback uncompressed.
func TestZstdRequestCompressionSettingsProbeSingleflightCacheAndXAIFallback(t *testing.T) {
	adapter, encrypted := newAlignmentTestAdapter(t, Config{})
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	adapter.settingsEncodings.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	var settingsCalls atomic.Int32
	var settingsHeaders http.Header
	var zstdBodies [][]byte
	var xaiBody []byte
	var xaiContentEncoding string
	var mu sync.Mutex
	probeGate := make(chan struct{})
	probeStarted := make(chan struct{}, 1)

	largeBody, err := json.Marshal(map[string]any{
		"model": "grok-4.5",
		"input": strings.Repeat("compressible-grok-build-payload-", 4096),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(largeBody) < buildZstdMinRequestBytes {
		t.Fatalf("largeBody too small: %d", len(largeBody))
	}

	var returnPrimary403 atomic.Bool
	adapter.http.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/v1/settings":
			count := settingsCalls.Add(1)
			mu.Lock()
			settingsHeaders = request.Header.Clone()
			mu.Unlock()
			if count == 1 {
				select {
				case probeStarted <- struct{}{}:
				default:
				}
				<-probeGate
			}
			return jsonResponse(http.StatusOK, `{"accept_request_encodings":["zstd"]}`, request), nil
		case request.URL.Host == "cli-chat-proxy.grok.com" && request.URL.Path == "/v1/responses":
			if request.Header.Get("Content-Encoding") != "zstd" {
				t.Errorf("expected Content-Encoding: zstd, got %q", request.Header.Get("Content-Encoding"))
			}
			raw, readErr := io.ReadAll(request.Body)
			if readErr != nil {
				return nil, readErr
			}
			if len(raw) >= len(largeBody) {
				t.Errorf("zstd body %d not smaller than original %d", len(raw), len(largeBody))
			}
			dec, decErr := zstd.NewReader(nil)
			if decErr != nil {
				return nil, decErr
			}
			defer dec.Close()
			plain, decErr := dec.DecodeAll(raw, nil)
			if decErr != nil {
				return nil, decErr
			}
			mu.Lock()
			zstdBodies = append(zstdBodies, plain)
			mu.Unlock()
			if returnPrimary403.Load() {
				return jsonResponse(http.StatusForbidden, `{"error":"forbidden"}`, request), nil
			}
			return jsonResponse(http.StatusOK, `{"id":"resp_zstd","output":[]}`, request), nil
		case request.URL.Host == "api.x.ai" && request.URL.Path == "/v1/responses":
			raw, readErr := io.ReadAll(request.Body)
			if readErr != nil {
				return nil, readErr
			}
			mu.Lock()
			xaiBody = raw
			xaiContentEncoding = request.Header.Get("Content-Encoding")
			mu.Unlock()
			return jsonResponse(http.StatusOK, `{"id":"resp_xai_plain","output":[]}`, request), nil
		default:
			t.Errorf("unexpected request: %s %s", request.Method, request.URL)
			return jsonResponse(http.StatusNotFound, `{}`, request), nil
		}
	})

	cred := account.Credential{
		ID: 21, Provider: account.ProviderBuild, UserID: "user-zstd", Email: "zstd@example.com",
		EncryptedAccessToken: encrypted, BuildSuperEntitled: true,
	}

	// Singleflight deduplication across 3 concurrent large requests.
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, callErr := adapter.ForwardResponse(context.Background(), provider.ResponseResourceRequest{
				Credential: cred, Method: http.MethodPost, Path: "/responses", Model: "grok-4.5",
				Body: largeBody,
			})
			if callErr != nil {
				errs <- callErr
				return
			}
			_ = resp.Body.Close()
		}()
	}
	<-probeStarted
	close(probeGate)
	wg.Wait()
	close(errs)
	for callErr := range errs {
		t.Fatal(callErr)
	}
	if settingsCalls.Load() != 1 {
		t.Fatalf("settings probe calls = %d, want 1 (singleflight deduped)", settingsCalls.Load())
	}
	// Verify full cli-chat-proxy headers on /v1/settings.
	for header, want := range map[string]string{
		"Authorization":            "Bearer access-token",
		"X-XAI-Token-Auth":         "xai-grok-cli",
		"x-userid":                 "user-zstd",
		"x-email":                  "zstd@example.com",
		"x-grok-client-version":    "1.0.60",
		"x-grok-client-identifier": "grok-shell",
		"x-grok-client-mode":       "interactive",
		"User-Agent":               "grok-shell/1.0.60 (linux; x86_64)",
		"Accept-Encoding":          "gzip, br, deflate",
	} {
		if got := settingsHeaders.Get(header); got != want {
			t.Fatalf("/v1/settings header %s = %q, want %q", header, got, want)
		}
	}
	if got := settingsHeaders.Get("Accept"); got != "" {
		t.Fatalf("/v1/settings unexpectedly sent Accept=%q", got)
	}
	if len(zstdBodies) != 3 {
		t.Fatalf("zstd decoded bodies count=%d, want 3", len(zstdBodies))
	}
	var decodedFirst map[string]any
	if err := json.Unmarshal(zstdBodies[0], &decodedFirst); err != nil {
		t.Fatalf("unmarshal decoded zstd body: %v", err)
	}
	cacheKey, _ := decodedFirst["prompt_cache_key"].(string)
	parsedKey, parseErr := uuid.Parse(cacheKey)
	if decodedFirst["model"] != "grok-4.5" || decodedFirst["input"] != strings.Repeat("compressible-grok-build-payload-", 4096) || parseErr != nil || parsedKey.Version() != uuid.Version(4) || parsedKey.Variant() != uuid.RFC4122 {
		t.Fatalf("decoded zstd body unexpected: model=%v key=%q (ver=%d err=%v)", decodedFirst["model"], cacheKey, parsedKey.Version(), parseErr)
	}

	// XAI 403 fallback must retain original uncompressed body bytes and never send Content-Encoding: zstd to api.x.ai.
	returnPrimary403.Store(true)
	fallbackResp, err := adapter.ForwardResponse(context.Background(), provider.ResponseResourceRequest{
		Credential: cred, Method: http.MethodPost, Path: "/responses", Model: "grok-4.5",
		Body: largeBody,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = fallbackResp.Body.Close()
	if xaiContentEncoding != "" || len(zstdBodies) != 4 || !bytes.Equal(xaiBody, zstdBodies[3]) {
		t.Fatalf("XAI fallback encoding=%q zstdCount=%d bodyMatch=%v", xaiContentEncoding, len(zstdBodies), len(zstdBodies) == 4 && bytes.Equal(xaiBody, zstdBodies[3]))
	}
	if settingsCalls.Load() != 1 {
		t.Fatalf("settings cache should still be warm, calls=%d", settingsCalls.Load())
	}

	// Advance clock past 30m TTL -> triggers re-probe.
	returnPrimary403.Store(false)
	nowMu.Lock()
	now = now.Add(settingsProbeCacheTTL + time.Second)
	nowMu.Unlock()
	reprobeResp, err := adapter.ForwardResponse(context.Background(), provider.ResponseResourceRequest{
		Credential: cred, Method: http.MethodPost, Path: "/responses", Model: "grok-4.5",
		Body: largeBody,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = reprobeResp.Body.Close()
	if settingsCalls.Load() != 2 {
		t.Fatalf("settings probe calls after TTL = %d, want 2", settingsCalls.Load())
	}
}

func TestZstdRequestCompressionGatesAndFailOpen(t *testing.T) {
	// 1. Incompressible random payload >= 64 KiB must fail-open to uncompressed when compressed >= original.
	randomBytes := make([]byte, buildZstdMinRequestBytes+4096)
	if _, err := rand.Read(randomBytes); err != nil {
		t.Fatal(err)
	}
	if out, ok := compressRequestBodyZstd(randomBytes); ok || !bytes.Equal(out, randomBytes) {
		t.Fatalf("incompressible payload should stay uncompressed: ok=%v len=%d", ok, len(out))
	}

	// 2. Settings probe failure fails open without failing inference request.
	adapter, encrypted := newAlignmentTestAdapter(t, Config{})
	largeBody, _ := json.Marshal(map[string]any{
		"model": "grok-4.5",
		"input": strings.Repeat("a", buildZstdMinRequestBytes+1024),
	})
	var seenEncoding string
	adapter.http.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == "/v1/settings" {
			return nil, errors.New("settings unreachable")
		}
		seenEncoding = request.Header.Get("Content-Encoding")
		return jsonResponse(http.StatusOK, `{"id":"resp_ok","output":[]}`, request), nil
	})
	resp, err := adapter.ForwardResponse(context.Background(), provider.ResponseResourceRequest{
		Credential: account.Credential{ID: 1, EncryptedAccessToken: encrypted},
		Method:     http.MethodPost, Path: "/responses", Model: "grok-4.5", Body: largeBody,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if seenEncoding != "" {
		t.Fatalf("failed settings probe must fail open, got Content-Encoding=%q", seenEncoding)
	}

	// 3. No compression when model is empty (no x-grok-model-override), path is /responses/compact, or body < 64 KiB.
	adapter2, encrypted2 := newAlignmentTestAdapter(t, Config{})
	adapter2.settingsEncodings.SeedOrigin("https://cli-chat-proxy.grok.com/v1", true, time.Hour)
	for _, tc := range []struct {
		name  string
		path  string
		model string
		body  []byte
	}{
		{name: "below 64KiB", path: "/responses", model: "grok-4.5", body: []byte(`{"model":"grok-4.5","input":"small"}`)},
		{name: "empty model", path: "/responses", model: "", body: largeBody},
		{name: "compact path", path: "/responses/compact", model: "grok-4.5", body: largeBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var encoding string
			adapter2.http.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
				encoding = request.Header.Get("Content-Encoding")
				return jsonResponse(http.StatusOK, `{"id":"resp_ok","output":[]}`, request), nil
			})
			r, err := adapter2.ForwardResponse(context.Background(), provider.ResponseResourceRequest{
				Credential: account.Credential{ID: 1, EncryptedAccessToken: encrypted2},
				Method:     http.MethodPost, Path: tc.path, Model: tc.model, Body: tc.body,
			})
			if err != nil {
				t.Fatal(err)
			}
			_ = r.Body.Close()
			if encoding != "" {
				t.Fatalf("%s unexpectedly compressed with %q", tc.name, encoding)
			}
		})
	}
}

// Item 7: include no_inline_citations, reasoning.effort "none", stream_tool_calls, compaction headers, video last_frame/keyframes.
func TestNoInlineCitationsIncludeAndStreamToolCallsPassThrough(t *testing.T) {
	modeldomain.ResetUpstreamProfiles()
	t.Cleanup(modeldomain.ResetUpstreamProfiles)
	modeldomain.RegisterUpstreamModelProfile("grok-search-model", modeldomain.UpstreamModelProfile{
		SupportsBackendSearch: true,
	})

	adapter, encrypted := newAlignmentTestAdapter(t, Config{})
	capturePayload := func(model, path, body string) map[string]any {
		var captured map[string]any
		adapter.http.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if err := json.NewDecoder(request.Body).Decode(&captured); err != nil {
				t.Fatal(err)
			}
			return jsonResponse(http.StatusOK, `{"id":"resp_1","output":[]}`, request), nil
		})
		resp, err := adapter.ForwardResponse(context.Background(), provider.ResponseResourceRequest{
			Credential: account.Credential{ID: 1, EncryptedAccessToken: encrypted},
			Method:     http.MethodPost, Path: path, Model: model, NormalizeBody: true,
			Body: []byte(body),
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return captured
	}

	// Catalog supports_backend_search -> appends no_inline_citations (deduped) and preserves stream_tool_calls.
	p1 := capturePayload("grok-search-model", "/responses", `{"model":"pub","input":"hi","stream_tool_calls":true}`)
	if p1["stream_tool_calls"] != true {
		t.Fatalf("stream_tool_calls was not preserved: %#v", p1)
	}
	inc1 := toStringSlice(p1["include"])
	if !containsExact(inc1, "reasoning.encrypted_content") || !containsExact(inc1, "no_inline_citations") {
		t.Fatalf("catalog backend search include = %#v", inc1)
	}

	// Deduped when already present.
	p2 := capturePayload("grok-search-model", "/responses", `{"model":"pub","input":"hi","include":["no_inline_citations","reasoning.encrypted_content"]}`)
	inc2 := toStringSlice(p2["include"])
	if countExact(inc2, "no_inline_citations") != 1 {
		t.Fatalf("no_inline_citations duplicated: %#v", inc2)
	}

	// Hosted web_search tool present on model without catalog flag -> appends no_inline_citations.
	p3 := capturePayload("grok-4.5", "/responses", `{"model":"pub","input":"hi","tools":[{"type":"web_search"}]}`)
	inc3 := toStringSlice(p3["include"])
	if !containsExact(inc3, "no_inline_citations") {
		t.Fatalf("hosted web_search include = %#v", inc3)
	}

	// /responses/compact must not append no_inline_citations.
	p4 := capturePayload("grok-search-model", "/responses/compact", `{"model":"pub","input":"hi"}`)
	inc4 := toStringSlice(p4["include"])
	if containsExact(inc4, "no_inline_citations") {
		t.Fatalf("/responses/compact must not append no_inline_citations: %#v", inc4)
	}

	// Untrusted third-party route is rejected by isTrustedBuildIncludeRouteURL.
	if isTrustedBuildIncludeRouteURL("https://api.openai.com/v1/responses", "https://cli-chat-proxy.grok.com/v1", "https://api.x.ai/v1") {
		t.Fatal("api.openai.com must not be a trusted xAI/proxy include route")
	}
}

func TestNormalizeBuildReasoningEffortNone(t *testing.T) {
	modeldomain.ResetUpstreamProfiles()
	t.Cleanup(modeldomain.ResetUpstreamProfiles)
	modeldomain.RegisterUpstreamModelProfile("grok-menu-with-none", modeldomain.UpstreamModelProfile{
		ReasoningEfforts: []string{"none", "low", "medium", "high"},
	})
	modeldomain.RegisterUpstreamModelProfile("grok-menu-no-none", modeldomain.UpstreamModelProfile{
		ReasoningEfforts: []string{"low", "medium", "high"},
	})

	// Supported by catalog -> passed verbatim (normalized lowercase).
	out1, err := normalizeBuildRequest([]byte(`{"reasoning":{"effort":"NONE"},"input":"hi"}`), "grok-menu-with-none", conversation.OperationResponses)
	if err != nil {
		t.Fatal(err)
	}
	var p1 map[string]any
	_ = json.Unmarshal(out1, &p1)
	if p1["reasoning"].(map[string]any)["effort"] != "none" {
		t.Fatalf("catalog none = %#v", p1["reasoning"])
	}

	// Supported by static multi-tier grok-4.3 -> passed verbatim.
	out2, err := normalizeBuildRequest([]byte(`{"reasoning":{"effort":"none"},"input":"hi"}`), "grok-4.3", conversation.OperationResponses)
	if err != nil {
		t.Fatal(err)
	}
	var p2 map[string]any
	_ = json.Unmarshal(out2, &p2)
	if p2["reasoning"].(map[string]any)["effort"] != "none" {
		t.Fatalf("grok-4.3 none = %#v", p2["reasoning"])
	}

	// Unsupported by catalog or static grok-4.5 -> effort omitted cleanly (empty reasoning object removed; summary preserved).
	for _, model := range []string{"grok-4.5", "grok-4.6", "grok-menu-no-none", "unknown-future-model"} {
		out, err := normalizeBuildRequest([]byte(`{"reasoning":{"effort":"none"},"input":"hi"}`), model, conversation.OperationResponses)
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		_ = json.Unmarshal(out, &payload)
		if payload["reasoning"] != nil {
			t.Fatalf("model %s should omit unsupported reasoning.effort=none, got %#v", model, payload["reasoning"])
		}

		withSummary, err := normalizeBuildRequest([]byte(`{"reasoning":{"effort":"none","summary":"concise"},"input":"hi"}`), model, conversation.OperationResponses)
		if err != nil {
			t.Fatal(err)
		}
		var payloadSummary map[string]any
		_ = json.Unmarshal(withSummary, &payloadSummary)
		reasoning, ok := payloadSummary["reasoning"].(map[string]any)
		if !ok || reasoning["summary"] != "concise" || reasoning["effort"] != nil {
			t.Fatalf("model %s should preserve summary while omitting effort=none, got %#v", model, payloadSummary["reasoning"])
		}
	}
}

func TestCompactionHeadersAndGatewayCompactionRequestIDPrefix(t *testing.T) {
	adapter, encrypted := newAlignmentTestAdapter(t, Config{})
	adapter.settingsEncodings.SetDisabled(true)

	// Valid non-negative integer compaction headers forwarded; invalid values omitted.
	var validHeaders, invalidHeaders http.Header
	adapter.http.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if validHeaders == nil {
			validHeaders = request.Header.Clone()
		} else {
			invalidHeaders = request.Header.Clone()
		}
		return jsonResponse(http.StatusOK, `{"id":"resp_1","output":[]}`, request), nil
	})
	resp, err := adapter.ForwardResponse(context.Background(), provider.ResponseResourceRequest{
		Credential: account.Credential{ID: 1, EncryptedAccessToken: encrypted},
		Method:     http.MethodPost, Path: "/responses", Model: "grok-4.5",
		CompactionsRemaining: "1", CompactionAt: "180000",
		Body: []byte(`{"model":"grok-4.5","input":"hi"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if validHeaders.Get("x-compactions-remaining") != "1" || validHeaders.Get("x-compaction-at") != "180000" {
		t.Fatalf("compaction headers = (%q, %q)", validHeaders.Get("x-compactions-remaining"), validHeaders.Get("x-compaction-at"))
	}

	resp2, err := adapter.ForwardResponse(context.Background(), provider.ResponseResourceRequest{
		Credential: account.Credential{ID: 1, EncryptedAccessToken: encrypted},
		Method:     http.MethodPost, Path: "/responses", Model: "grok-4.5",
		CompactionsRemaining: "-1", CompactionAt: "not-a-number",
		Body: []byte(`{"model":"grok-4.5","input":"hi"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if invalidHeaders.Get("x-compactions-remaining") != "" || invalidHeaders.Get("x-compaction-at") != "" {
		t.Fatalf("invalid compaction headers must be omitted: (%q, %q)", invalidHeaders.Get("x-compactions-remaining"), invalidHeaders.Get("x-compaction-at"))
	}

	// Gateway compaction uses x-grok-req-id: "xai-compact-" + uuid.
	var compactReqID string
	adapter.http.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		compactReqID = request.Header.Get("x-grok-req-id")
		return sseResponse(http.StatusOK, compactionSampleSSE("resp_cmp", healthyCompactionSummary()), request), nil
	})
	compactBody := []byte(`{"model":"grok-4.5","input":[{"type":"message","role":"user","content":"hello"},{"type":"compaction_trigger"}]}`)
	compactResp, err := adapter.ForwardResponse(context.Background(), provider.ResponseResourceRequest{
		Credential: account.Credential{ID: 1, EncryptedAccessToken: encrypted},
		Method:     http.MethodPost, Path: "/responses", Model: "grok-4.5",
		NormalizeBody: true, Body: compactBody,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = compactResp.Body.Close()
	trimmedUUID, ok := strings.CutPrefix(compactReqID, "xai-compact-")
	if !ok {
		t.Fatalf("compaction x-grok-req-id = %q, want prefix xai-compact-", compactReqID)
	}
	if _, err := uuid.Parse(trimmedUUID); err != nil {
		t.Fatalf("compaction x-grok-req-id suffix invalid UUID: %q (%v)", trimmedUUID, err)
	}
}

func TestVideoCreatePayloadLastFrameAndKeyframesMapping(t *testing.T) {
	req := provider.VideoRequest{
		Prompt:       "smooth transition",
		Duration:     6,
		ImageURL:     "https://cdn.example.com/first.png",
		LastFrameURL: "https://cdn.example.com/last.png",
		Keyframes: []provider.VideoKeyframe{
			{ImageURL: "https://cdn.example.com/mid.png", TimestampS: 3.0},
		},
	}
	if got := buildVideoImageCount(req); got != 3 {
		t.Fatalf("buildVideoImageCount = %d, want 3", got)
	}

	buildPayload, err := videoCreatePayload(req, "", buildVideoRequestProfile)
	if err != nil {
		t.Fatal(err)
	}
	if buildPayload["last_frame"].(map[string]any)["image_url"] != "https://cdn.example.com/last.png" {
		t.Fatalf("Build last_frame = %#v", buildPayload["last_frame"])
	}
	buildKFs := buildPayload["keyframes"].([]map[string]any)
	if len(buildKFs) != 1 || buildKFs[0]["image"].(map[string]any)["image_url"] != "https://cdn.example.com/mid.png" || buildKFs[0]["timestamp_s"] != 3.0 {
		t.Fatalf("Build keyframes = %#v", buildKFs)
	}

	xaiPayload, err := videoCreatePayload(req, "https://public.example/upload", xaiVideoRequestProfile)
	if err != nil {
		t.Fatal(err)
	}
	if xaiPayload["last_frame"].(map[string]any)["url"] != "https://cdn.example.com/last.png" {
		t.Fatalf("XAI last_frame = %#v", xaiPayload["last_frame"])
	}
	xaiKFs := xaiPayload["keyframes"].([]map[string]any)
	if len(xaiKFs) != 1 || xaiKFs[0]["image"].(map[string]any)["url"] != "https://cdn.example.com/mid.png" || xaiKFs[0]["timestamp_s"] != 3.0 {
		t.Fatalf("XAI keyframes = %#v", xaiKFs)
	}

	for _, bad := range []provider.VideoKeyframe{
		{ImageURL: "", TimestampS: 1.0},
		{ImageURL: "https://cdn.example.com/k.png", TimestampS: -0.5},
		{ImageURL: "https://cdn.example.com/k.png", TimestampS: math.NaN()},
		{ImageURL: "https://cdn.example.com/k.png", TimestampS: math.Inf(1)},
	} {
		if _, err := videoCreatePayload(provider.VideoRequest{Prompt: "x", Keyframes: []provider.VideoKeyframe{bad}}, "", buildVideoRequestProfile); err == nil {
			t.Fatalf("expected validation error for keyframe %+v", bad)
		}
	}
}

// Item 8 (CLI half): WithForceHTTP1 on TransientRetry==1, direct CheckRedirect, response metadata headers.
func TestCLIForceHTTP1OnFirstTransientRetryAndDirectCheckRedirectAndMetadataHeaders(t *testing.T) {
	adapter, encrypted := newAlignmentTestAdapter(t, Config{})

	// 1. Direct fallback transport has pool-less HTTP/1.1 transport configured cleanly.
	http1Transport := adapter.base.http1.Load()
	if http1Transport == nil || http1Transport.ForceAttemptHTTP2 || !http1Transport.DisableKeepAlives || http1Transport.TLSNextProto == nil || len(http1Transport.TLSNextProto) != 0 {
		t.Fatalf("direct HTTP/1.1 transport not configured as pool-less HTTP/1.1: %+v", http1Transport)
	}

	// 2. Direct fallback http.Client does NOT follow 302 redirects (matching buildclient.go).
	var redirectHits atomic.Int32
	redirectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		if r.URL.Path == "/v1/responses" {
			http.Redirect(w, r, "/followed", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(redirectServer.Close)
	redirectAdapter, redirectEnc := newAlignmentTestAdapter(t, Config{BaseURL: redirectServer.URL + "/v1"})
	redirectResp, err := redirectAdapter.ForwardResponse(context.Background(), provider.ResponseResourceRequest{
		Credential: account.Credential{ID: 1, EncryptedAccessToken: redirectEnc},
		Method:     http.MethodPost, Path: "/responses", Model: "grok-4.5",
		Body: []byte(`{"model":"grok-4.5","input":"hi"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = redirectResp.Body.Close()
	if redirectResp.StatusCode != http.StatusFound || redirectHits.Load() != 1 {
		t.Fatalf("direct fallback followed redirect: status=%d hits=%d", redirectResp.StatusCode, redirectHits.Load())
	}

	// 3. TransientRetry == 1 arms ForceHTTP1 in request context; 0 and 2 do not.
	for _, retry := range []int{0, 1, 2} {
		var sawForceHTTP1 bool
		adapter.http.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
			sawForceHTTP1 = infraegress.ForceHTTP1FromContext(request.Context())
			header := make(http.Header)
			header.Set("Content-Type", "application/json")
			header.Set("x-grok-context-window", "256000")
			header.Set("x-grok-max-completion-tokens", "32768")
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     header,
				Body:       io.NopCloser(strings.NewReader(`{"id":"resp_meta","output":[]}`)),
				Request:    request,
			}, nil
		})
		resp, err := adapter.ForwardResponse(context.Background(), provider.ResponseResourceRequest{
			Credential: account.Credential{ID: 1, EncryptedAccessToken: encrypted},
			Method:     http.MethodPost, Path: "/responses", Model: "grok-4.5",
			TransientRetry: retry, Body: []byte(`{"model":"grok-4.5","input":"hi"}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		wantForce := retry == 1
		if sawForceHTTP1 != wantForce {
			t.Fatalf("TransientRetry=%d ForceHTTP1=%v, want %v", retry, sawForceHTTP1, wantForce)
		}
		if resp.ContextWindow != 256000 || resp.MaxCompletionTokens != 32768 {
			t.Fatalf("response metadata = (contextWindow=%d, maxCompletion=%d)", resp.ContextWindow, resp.MaxCompletionTokens)
		}
	}
}

func toStringSlice(raw any) []string {
	items, _ := raw.([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func containsExact(items []string, want string) bool {
	return countExact(items, want) > 0
}

func countExact(items []string, want string) int {
	n := 0
	for _, item := range items {
		if item == want {
			n++
		}
	}
	return n
}
