package inference

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	accountapp "github.com/chenyme/grok2api/backend/internal/application/account"
	clientkeyapp "github.com/chenyme/grok2api/backend/internal/application/clientkey"
	"github.com/chenyme/grok2api/backend/internal/application/gateway"
	"github.com/chenyme/grok2api/backend/internal/domain/account"
	clientkeydomain "github.com/chenyme/grok2api/backend/internal/domain/clientkey"
	mediadomain "github.com/chenyme/grok2api/backend/internal/domain/media"
	modeldomain "github.com/chenyme/grok2api/backend/internal/domain/model"
	"github.com/chenyme/grok2api/backend/internal/infra/persistence/relational"
	"github.com/chenyme/grok2api/backend/internal/infra/provider"
	"github.com/chenyme/grok2api/backend/internal/infra/runtime/memory"
	"github.com/chenyme/grok2api/backend/internal/infra/security"
	"github.com/chenyme/grok2api/backend/internal/transport/http/middleware"
	"github.com/gin-gonic/gin"
)

func TestNormalizeNonNegativeIntHeader(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "zero", in: "0", want: "0"},
		{name: "positive", in: "3", want: "3"},
		{name: "trimmed", in: "  128000 \t", want: "128000"},
		{name: "max uint64", in: "18446744073709551615", want: "18446744073709551615"},
		{name: "empty", in: "", want: ""},
		{name: "spaces only", in: "   ", want: ""},
		{name: "negative", in: "-1", want: ""},
		{name: "plus prefix", in: "+1", want: ""},
		{name: "float", in: "1.5", want: ""},
		{name: "letters", in: "abc", want: ""},
		{name: "internal space", in: "1 2", want: ""},
		{name: "uint64 overflow", in: "18446744073709551616", want: ""},
		{name: "too many digits", in: "123456789012345678901", want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeNonNegativeIntHeader(tc.in); got != tc.want {
				t.Fatalf("normalizeNonNegativeIntHeader(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestCopyHeadersStripsInternalGrokHeaders(t *testing.T) {
	source := make(http.Header)
	source["x-grok-context-window"] = []string{"262144"}
	source["X-Grok-Max-Completion-Tokens"] = []string{"65536"}
	source["x-models-etag"] = []string{`"etag-1"`}
	source.Set("Content-Type", "text/event-stream")
	source.Set("X-Request-Id", "req_keep")

	destination := make(http.Header)
	copyHeaders(destination, source)

	if destination.Get("Content-Type") != "text/event-stream" || destination.Get("X-Request-Id") != "req_keep" {
		t.Fatalf("expected headers missing: %#v", destination)
	}
	for name := range destination {
		switch strings.ToLower(name) {
		case "x-grok-context-window", "x-grok-max-completion-tokens", "x-models-etag":
			t.Fatalf("internal upstream header %q leaked into client response: %#v", name, destination)
		}
	}
}

func TestExtractMetadataClampsNegativeUsageAndExtractsContextDetails(t *testing.T) {
	positive := extractMetadata([]byte(`{
		"id":"resp_pos",
		"model":"grok-4.5",
		"usage":{
			"input_tokens":1200,
			"output_tokens":300,
			"total_tokens":1500,
			"cost_in_usd_ticks":42000,
			"context_details":{"input_tokens":1100,"output_tokens":280}
		}
	}`))
	if positive.Usage.CostInUSDTicks != 42000 || positive.Usage.ContextInputTokens != 1100 || positive.Usage.ContextOutputTokens != 280 {
		t.Fatalf("positive usage = %#v", positive.Usage)
	}

	negative := extractMetadata([]byte(`{
		"id":"resp_neg",
		"model":"grok-4.5",
		"usage":{
			"input_tokens":-10,
			"output_tokens":-5,
			"total_tokens":-15,
			"cost_in_usd_ticks":-99,
			"num_sources_used":-1,
			"num_server_side_tools_used":-2,
			"cache_creation_input_tokens":-7,
			"input_tokens_details":{"cached_tokens":-3},
			"output_tokens_details":{"reasoning_tokens":-4},
			"context_details":{"input_tokens":-100,"output_tokens":-50}
		}
	}`))
	if negative.Usage.InputTokens != 0 || negative.Usage.OutputTokens != 0 || negative.Usage.TotalTokens != 0 ||
		negative.Usage.CachedInputTokens != 0 || negative.Usage.ReasoningTokens != 0 ||
		negative.Usage.CostInUSDTicks != 0 || negative.Usage.NumSourcesUsed != 0 || negative.Usage.NumServerSideToolsUsed != 0 ||
		negative.Usage.ContextInputTokens != 0 || negative.Usage.ContextOutputTokens != 0 || negative.cacheCreationInputTokens != 0 {
		t.Fatalf("negative usage was not clamped to 0: %#v (cacheCreation=%d)", negative.Usage, negative.cacheCreationInputTokens)
	}
}

type capturingBuildAdapter struct {
	mu               sync.Mutex
	responseRequests []provider.ResponseResourceRequest
	videoRequests    []provider.VideoRequest
	responseHeaders  http.Header
}

func (a *capturingBuildAdapter) Provider() account.Provider { return account.ProviderBuild }

func (a *capturingBuildAdapter) Definition() provider.Definition {
	return provider.Definition{
		Provider:          account.ProviderBuild,
		ModelNamespace:    account.ProviderBuild.ModelNamespace(),
		ModelCatalog:      provider.ModelCatalogRemote,
		ModelCapabilities: []modeldomain.Capability{modeldomain.CapabilityResponses, modeldomain.CapabilityVideo},
		Quota:             provider.QuotaBilling,
		Credential: provider.CredentialSurface{
			AuthType: account.AuthTypeOAuth, Import: true, Refresh: true, DeviceOAuth: true,
		},
		Conversation: provider.ConversationSurface{
			Responses: true, ChatCompletions: true, Messages: true, Compact: true, StoredResponses: true,
		},
		Media:     provider.MediaSurface{VideoGeneration: true},
		Inference: provider.InferencePolicy{Usage: provider.UsageUpstream},
	}
}

func (a *capturingBuildAdapter) ForwardResponse(_ context.Context, request provider.ResponseResourceRequest) (*provider.Response, error) {
	a.mu.Lock()
	a.responseRequests = append(a.responseRequests, request)
	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	for k, vals := range a.responseHeaders {
		headers[k] = append([]string(nil), vals...)
	}
	a.mu.Unlock()

	body := `{"id":"resp_test","object":"response","status":"completed","model":"grok-4.5","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}`
	return &provider.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     headers,
		Body:       io.NopCloser(strings.NewReader(body)),
		QuotaUnits: 1,
	}, nil
}

func (a *capturingBuildAdapter) GenerateVideo(_ context.Context, request provider.VideoRequest) (provider.VideoResult, error) {
	a.mu.Lock()
	a.videoRequests = append(a.videoRequests, request)
	a.mu.Unlock()
	return provider.VideoResult{AssetID: "vid_captured", ContentType: "video/mp4"}, nil
}

func (a *capturingBuildAdapter) lastResponseRequest() provider.ResponseResourceRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.responseRequests) == 0 {
		return provider.ResponseResourceRequest{}
	}
	return a.responseRequests[len(a.responseRequests)-1]
}

type stubInferenceMediaAssetStore struct {
	assets map[string]struct {
		kind string
		mime string
		data []byte
	}
}

func (s *stubInferenceMediaAssetStore) SaveVideo(context.Context, string, string, io.Reader) (mediadomain.Asset, error) {
	return mediadomain.Asset{}, errors.New("not implemented")
}

func (s *stubInferenceMediaAssetStore) OpenVideo(context.Context, string) (mediadomain.Asset, io.ReadCloser, error) {
	return mediadomain.Asset{}, nil, errors.New("not implemented")
}

func (s *stubInferenceMediaAssetStore) OpenInputAsset(_ context.Context, id string) (mediadomain.Asset, io.ReadCloser, error) {
	entry, ok := s.assets[id]
	if !ok {
		return mediadomain.Asset{}, nil, errors.New("asset not found")
	}
	return mediadomain.Asset{
		ID:        id,
		Kind:      entry.kind,
		MIMEType:  entry.mime,
		SizeBytes: int64(len(entry.data)),
	}, io.NopCloser(bytes.NewReader(entry.data)), nil
}

func (s *stubInferenceMediaAssetStore) ReleaseInputAssets(context.Context, []string) error { return nil }

func newTestInferenceGateway(t *testing.T, adapter *capturingBuildAdapter, assetStore *stubInferenceMediaAssetStore) (*gin.Engine, *relational.MediaJobRepository, clientkeydomain.Key) {
	t.Helper()
	ctx := context.Background()
	database, err := relational.OpenSQLite(ctx, filepath.Join(t.TempDir(), "inference-handler.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.InitializeSchema(ctx); err != nil {
		t.Fatal(err)
	}

	rawKey := make([]byte, 32)
	if _, err := rand.Read(rawKey); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewCipher(base64.StdEncoding.EncodeToString(rawKey))
	if err != nil {
		t.Fatal(err)
	}

	accountRepo := relational.NewAccountRepository(database)
	modelRepo := relational.NewModelRepository(database)
	auditRepo := relational.NewAuditRepository(database)
	mediaRepo := relational.NewMediaJobRepository(database)
	keyRepo := relational.NewClientKeyRepository(database)

	key, err := keyRepo.Create(ctx, clientkeydomain.Key{
		Name: "test-key", Prefix: "test-key", SecretHash: strings.Repeat("c", 64),
		EncryptedSecret: "encrypted", Enabled: true, RPMLimit: 600, MaxConcurrent: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	encryptedToken, err := cipher.Encrypt("access-token")
	if err != nil {
		t.Fatal(err)
	}
	credential, _, err := accountRepo.UpsertByIdentity(ctx, account.Credential{
		Provider: account.ProviderBuild, AuthType: account.AuthTypeOAuth,
		Name: "build-1", SourceKey: "build-1", UserID: "user-1", Email: "u1@example.com",
		EncryptedAccessToken: encryptedToken, ExpiresAt: time.Now().Add(time.Hour),
		Enabled: true, AuthStatus: account.AuthStatusActive, Priority: 100, MaxConcurrent: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	models := []string{"grok-4.5", "grok-imagine-video-1.5"}
	if err := modelRepo.UpsertDiscovered(ctx, account.ProviderBuild, models); err != nil {
		t.Fatal(err)
	}
	if err := modelRepo.ReplaceAccountCapabilities(ctx, credential.ID, models, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	registry := provider.NewRegistry(adapter)
	sticky := memory.NewStickyStore()
	accountService := accountapp.NewService(accountRepo, auditRepo, memory.NewDeviceSessionStore(), sticky, registry, cipher, nil)
	selector := gateway.NewSelector(accountRepo, memory.NewConcurrencyLimiter(), sticky, registry, time.Hour, time.Second, time.Minute)
	svc := gateway.NewService(modelRepo, auditRepo, accountService, clientkeyapp.NewService(keyRepo, nil, nil, 600, 8, nil), registry, selector, relational.NewResponseRepository(database), 1)
	svc.ConfigureMedia(mediaRepo, 1)
	if assetStore != nil {
		svc.ConfigureMediaAssets(assetStore)
	}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	group := router.Group("/v1", func(c *gin.Context) {
		c.Set(middleware.ClientKey, key)
		c.Set(middleware.RequestIDKey, "req-test-id")
		c.Next()
	})
	NewHandler(svc, nil, 1<<20).Register(group)
	return router, mediaRepo, key
}

func TestCompactionHintHeadersAndInternalResponseHeaderStrippingEndToEnd(t *testing.T) {
	adapter := &capturingBuildAdapter{
		responseHeaders: http.Header{
			"X-Grok-Context-Window":        {"262144"},
			"X-Grok-Max-Completion-Tokens": {"65536"},
			"X-Models-Etag":                {`"etag-internal"`},
			"X-Request-Id":                 {"upstream-req-1"},
		},
	}
	router, _, _ := newTestInferenceGateway(t, adapter, nil)

	tests := []struct {
		name           string
		path           string
		headers        map[string]string
		body           string
		wantRemaining  string
		wantCompactAt  string
		wantTurnIdx    string
	}{
		{
			name: "responses valid compaction hints and turn idx",
			path: "/v1/responses",
			headers: map[string]string{
				"x-grok-turn-idx":         "3",
				"x-compactions-remaining": "2",
				"x-compaction-at":         "128000",
			},
			body:          `{"model":"grok-4.5","input":"hello"}`,
			wantRemaining: "2",
			wantCompactAt: "128000",
			wantTurnIdx:   "3",
		},
		{
			name: "responses zero and trimmed compaction hints",
			path: "/v1/responses",
			headers: map[string]string{
				"x-compactions-remaining": " 0 ",
				"x-compaction-at":         " 64000 ",
			},
			body:          `{"model":"grok-4.5","input":"hello"}`,
			wantRemaining: "0",
			wantCompactAt: "64000",
		},
		{
			name: "responses invalid negative and non-numeric compaction hints dropped",
			path: "/v1/responses",
			headers: map[string]string{
				"x-compactions-remaining": "-1",
				"x-compaction-at":         "not-an-int",
			},
			body:          `{"model":"grok-4.5","input":"hello"}`,
			wantRemaining: "",
			wantCompactAt: "",
		},
		{
			name: "chat completions forwards validated compaction hints",
			path: "/v1/chat/completions",
			headers: map[string]string{
				"x-compactions-remaining": "1",
				"x-compaction-at":         "96000",
			},
			body:          `{"model":"grok-4.5","messages":[{"role":"user","content":"hi"}]}`,
			wantRemaining: "1",
			wantCompactAt: "96000",
		},
		{
			name: "anthropic messages forwards validated compaction hints",
			path: "/v1/messages",
			headers: map[string]string{
				"anthropic-version":       "2023-06-01",
				"x-compactions-remaining": "4",
				"x-compaction-at":         "150000",
			},
			body:          `{"model":"grok-4.5","max_tokens":128,"messages":[{"role":"user","content":"hi"}]}`,
			wantRemaining: "4",
			wantCompactAt: "150000",
		},
		{
			name: "responses compact forwards validated compaction hints",
			path: "/v1/responses/compact",
			headers: map[string]string{
				"x-compactions-remaining": "1",
				"x-compaction-at":         "180000",
			},
			body:          `{"model":"grok-4.5","input":"hello"}`,
			wantRemaining: "1",
			wantCompactAt: "180000",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}

			got := adapter.lastResponseRequest()
			if got.CompactionsRemaining != tc.wantRemaining || got.CompactionAt != tc.wantCompactAt || got.GrokTurnIndex != tc.wantTurnIdx {
				t.Fatalf("forwarded headers = (remaining=%q, at=%q, turn=%q), want (%q, %q, %q)",
					got.CompactionsRemaining, got.CompactionAt, got.GrokTurnIndex,
					tc.wantRemaining, tc.wantCompactAt, tc.wantTurnIdx)
			}
			for _, stripped := range []string{"X-Grok-Context-Window", "X-Grok-Max-Completion-Tokens", "X-Models-Etag"} {
				if value := rec.Header().Get(stripped); value != "" {
					t.Fatalf("internal upstream header %q leaked to client: %q", stripped, value)
				}
			}
			if rec.Header().Get("X-Request-Id") != "upstream-req-1" {
				t.Fatalf("expected X-Request-Id to pass through, got %q", rec.Header().Get("X-Request-Id"))
			}
		})
	}
}

func TestVideoLastFrameAndKeyframesHTTPValidationAndGatewayWiring(t *testing.T) {
	fileID := "input_abcdefghijklmnopqrstuvwxyz012345"
	assets := &stubInferenceMediaAssetStore{
		assets: map[string]struct {
			kind string
			mime string
			data []byte
		}{
			fileID: {kind: "image", mime: "image/png", data: []byte("png-data")},
		},
	}
	adapter := &capturingBuildAdapter{}
	router, mediaRepo, key := newTestInferenceGateway(t, adapter, assets)

	t.Run("rejects invalid last_frame and keyframes payloads", func(t *testing.T) {
		badCases := []struct {
			name string
			path string
			body string
			want string
		}{
			{
				name: "empty last_frame",
				path: "/v1/videos/generations",
				body: `{"model":"grok-imagine-video-1.5","prompt":"test","last_frame":{}}`,
				want: "last_frame",
			},
			{
				name: "last_frame both url and file_id",
				path: "/v1/videos/generations",
				body: `{"model":"grok-imagine-video-1.5","prompt":"test","last_frame":{"url":"https://example.com/e.png","file_id":"` + fileID + `"}}`,
				want: "url 或 file_id",
			},
			{
				name: "last_frame bad file_id",
				path: "/v1/videos/generations",
				body: `{"model":"grok-imagine-video-1.5","prompt":"test","last_frame":{"file_id":"bad"}}`,
				want: "last_frame.file_id",
			},
			{
				name: "keyframe missing timestamp_s",
				path: "/v1/videos/generations",
				body: `{"model":"grok-imagine-video-1.5","prompt":"test","keyframes":[{"image":{"url":"https://example.com/k.png"}}]}`,
				want: "timestamp_s",
			},
			{
				name: "keyframe negative timestamp_s",
				path: "/v1/videos/generations",
				body: `{"model":"grok-imagine-video-1.5","prompt":"test","keyframes":[{"image":{"url":"https://example.com/k.png"},"timestamp_s":-0.5}]}`,
				want: "timestamp_s",
			},
			{
				name: "keyframe missing image",
				path: "/v1/videos/generations",
				body: `{"model":"grok-imagine-video-1.5","prompt":"test","keyframes":[{"timestamp_s":1.5}]}`,
				want: "keyframes[0].image",
			},
			{
				name: "total images exceeding max limit",
				path: "/v1/videos/generations",
				body: `{
					"model":"grok-imagine-video-1.5","prompt":"test",
					"image":{"url":"https://example.com/start.png"},
					"last_frame":{"url":"https://example.com/end.png"},
					"keyframes":[
						{"image":{"url":"https://example.com/1.png"},"timestamp_s":1},
						{"image":{"url":"https://example.com/2.png"},"timestamp_s":2},
						{"image":{"url":"https://example.com/3.png"},"timestamp_s":3},
						{"image":{"url":"https://example.com/4.png"},"timestamp_s":4},
						{"image":{"url":"https://example.com/5.png"},"timestamp_s":5},
						{"image":{"url":"https://example.com/6.png"},"timestamp_s":6},
						{"image":{"url":"https://example.com/7.png"},"timestamp_s":7}
					]
				}`,
				want: "总数不能超过",
			},
			{
				name: "edit rejects last_frame",
				path: "/v1/videos/edits",
				body: `{"model":"grok-imagine-video-1.5","prompt":"edit","video":{"url":"https://example.com/v.mp4"},"last_frame":{"url":"https://example.com/e.png"}}`,
				want: "last_frame",
			},
			{
				name: "extend rejects keyframes",
				path: "/v1/videos/extensions",
				body: `{"model":"grok-imagine-video-1.5","prompt":"extend","video":{"url":"https://example.com/v.mp4"},"keyframes":[{"image":{"url":"https://example.com/k.png"},"timestamp_s":1.0}]}`,
				want: "keyframes",
			},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.want) {
					t.Fatalf("status=%d body=%s, want 400 containing %q", rec.Code, rec.Body.String(), tc.want)
				}
			})
		}
	})

	t.Run("accepts last_frame and keyframes with url and file_id and persists job input", func(t *testing.T) {
		body := `{
			"model":"grok-imagine-video-1.5",
			"prompt":"smooth transition",
			"duration":8,
			"aspect_ratio":"16:9",
			"resolution":"720p",
			"image":{"url":"https://example.com/start.png"},
			"last_frame":{"url":"https://example.com/end.png"},
			"keyframes":[
				{"image":{"url":"https://example.com/k0.png"},"timestamp_s":0},
				{"image":{"file_id":"` + fileID + `"},"timestamp_s":3.5}
			]
		}`
		req := httptest.NewRequest(http.MethodPost, "/v1/videos/generations", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp struct {
			RequestID string `json:"request_id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.RequestID == "" {
			t.Fatalf("invalid response = %s err = %v", rec.Body.String(), err)
		}
		now := time.Now().UTC()
		job, claimed, err := mediaRepo.TryClaimMediaJob(context.Background(), resp.RequestID, now, now.Add(time.Hour), "claim-test-frames")
		if err != nil || !claimed {
			t.Fatalf("TryClaimMediaJob: claimed=%v err=%v", claimed, err)
		}
		if job.ClientKeyID != key.ID || job.InputImageCount != 4 {
			t.Fatalf("job clientKey=%d InputImageCount=%d, want key=%d count=4", job.ClientKeyID, job.InputImageCount, key.ID)
		}
		var persisted struct {
			ImageURL     string                   `json:"image_url"`
			LastFrameURL string                   `json:"last_frame_url"`
			Keyframes    []provider.VideoKeyframe `json:"keyframes"`
		}
		if err := json.Unmarshal([]byte(job.InputJSON), &persisted); err != nil {
			t.Fatalf("unmarshal InputJSON %q: %v", job.InputJSON, err)
		}
		if persisted.ImageURL != "https://example.com/start.png" || persisted.LastFrameURL != "https://example.com/end.png" {
			t.Fatalf("persisted frames = %#v", persisted)
		}
		wantFileRef := gateway.VideoInputFileReference(fileID)
		if len(persisted.Keyframes) != 2 ||
			persisted.Keyframes[0].ImageURL != "https://example.com/k0.png" || persisted.Keyframes[0].TimestampS != 0 ||
			persisted.Keyframes[1].ImageURL != wantFileRef || persisted.Keyframes[1].TimestampS != 3.5 {
			t.Fatalf("persisted keyframes = %#v", persisted.Keyframes)
		}
	})

	t.Run("accepts promptless last_frame-only and keyframes-only generation", func(t *testing.T) {
		for _, body := range []string{
			`{"model":"grok-imagine-video-1.5","last_frame":{"url":"https://example.com/end.png"}}`,
			`{"model":"grok-imagine-video-1.5","keyframes":[{"image":{"url":"https://example.com/k.png"},"timestamp_s":2.0}]}`,
		} {
			req := httptest.NewRequest(http.MethodPost, "/v1/videos/generations", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("body=%s status=%d resp=%s", body, rec.Code, rec.Body.String())
			}
		}
	})
}
