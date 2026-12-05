package gateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	accountapp "github.com/chenyme/grok2api/backend/internal/application/account"
	clientkeyapp "github.com/chenyme/grok2api/backend/internal/application/clientkey"
	"github.com/chenyme/grok2api/backend/internal/domain/account"
	"github.com/chenyme/grok2api/backend/internal/domain/audit"
	"github.com/chenyme/grok2api/backend/internal/domain/clientkey"
	"github.com/chenyme/grok2api/backend/internal/domain/media"
	"github.com/chenyme/grok2api/backend/internal/domain/model"
	"github.com/chenyme/grok2api/backend/internal/infra/persistence/relational"
	"github.com/chenyme/grok2api/backend/internal/infra/provider"
	"github.com/chenyme/grok2api/backend/internal/infra/runtime/memory"
	"github.com/chenyme/grok2api/backend/internal/repository"
)

func TestVideoQuotaModeUsesWeb720pProduct(t *testing.T) {
	tests := []struct {
		provider   account.Provider
		resolution string
		want       string
	}{
		{account.ProviderWeb, "", account.QuotaModeWebVideo720p},
		{account.ProviderWeb, "720p", account.QuotaModeWebVideo720p},
		{account.ProviderWeb, "480p", account.QuotaModeWebVideo},
		{account.ProviderConsole, "720p", account.QuotaModeWebVideo},
	}
	for _, test := range tests {
		if got := videoQuotaMode(test.provider, account.QuotaModeWebVideo, test.resolution); got != test.want {
			t.Fatalf("videoQuotaMode(%s, %q) = %q, want %q", test.provider, test.resolution, got, test.want)
		}
	}
}

func TestVideoQuotaFinalizationKeepsEffectiveConsumptionFence(t *testing.T) {
	refreshMode, decrementMode, availabilityMode := quotaFinalizationModes(account.QuotaModeWebVideo720p, account.QuotaGroupWebImagine)
	if refreshMode != account.QuotaGroupWebImagine || decrementMode != account.QuotaModeWebVideo720p || availabilityMode != "" {
		t.Fatalf("refresh=%q decrement=%q availability=%q", refreshMode, decrementMode, availabilityMode)
	}
	refreshMode, decrementMode, availabilityMode = quotaFinalizationModes("weekly", account.QuotaGroupWebImagine)
	if refreshMode != "weekly" || decrementMode != "weekly" || availabilityMode != account.QuotaGroupWebImagine {
		t.Fatalf("shared weekly refresh=%q decrement=%q availability=%q", refreshMode, decrementMode, availabilityMode)
	}
}

func TestGetVideoExposesOnlyReadableResultAsset(t *testing.T) {
	completed := media.Job{
		ID: "video_status", ClientKeyID: 7, Status: media.StatusCompleted,
		ResultAssetID: "vid_local", UpstreamURL: "https://assets.grok.com/video.mp4",
	}
	tests := []struct {
		name  string
		store videoAssetStore
		want  string
	}{
		{
			name: "available",
			store: &videoAssetStoreStub{
				openAsset: media.Asset{ID: "vid_local", Kind: "video", MIMEType: "video/mp4"},
				openData:  []byte("video"),
			},
			want: "vid_local",
		},
		{name: "missing", store: &videoAssetStoreStub{openErr: errors.New("asset missing")}},
		{name: "storage unavailable"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := &Service{mediaJobs: &videoUsageRepository{job: completed}, mediaAssets: test.store}
			job, err := service.GetVideo(context.Background(), completed.ID, clientkey.Key{ID: completed.ClientKeyID})
			if err != nil {
				t.Fatal(err)
			}
			if job.ResultAssetID != test.want {
				t.Fatalf("result asset ID = %q, want %q", job.ResultAssetID, test.want)
			}
		})
	}
}

func TestOpenVideoContentKeepsLocalAssetFastPath(t *testing.T) {
	completed := media.Job{
		ID: "video_content", ClientKeyID: 7, Status: media.StatusCompleted,
		ResultAssetID: "vid_local", UpstreamURL: "https://assets.grok.com/video.mp4",
	}
	service := &Service{
		mediaJobs: &videoUsageRepository{job: completed},
		mediaAssets: &videoAssetStoreStub{
			openAsset: media.Asset{ID: "vid_local", Kind: "video", MIMEType: "video/mp4", SizeBytes: 5},
			openData:  []byte("video"),
		},
	}
	body, contentType, size, err := service.OpenVideoContent(context.Background(), completed.ID, clientkey.Key{ID: completed.ClientKeyID})
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()
	data, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "video" || contentType != "video/mp4" || size != 5 {
		t.Fatalf("content = %q, type = %q, size = %d", data, contentType, size)
	}
}

func TestRecoverVideoJobsRetriesUsageWithoutRegeneratingVideo(t *testing.T) {
	completedAt := time.Now().UTC()
	repository := &videoUsageRepository{job: media.Job{
		ID: "video_usage_recovery", RequestID: "request-usage-recovery",
		ClientKeyID: 1, ClientKeyName: "client", AccountID: 2, AccountName: "account",
		Provider: "grok_web", Model: "custom-video", ModelRouteID: 3, UpstreamModel: "Web/grok-imagine-video",
		Seconds: 8, Quality: "720p", Status: media.StatusCompleted, InputImageCount: 2, CreatedAt: completedAt.Add(-time.Minute), CompletedAt: &completedAt,
	}}
	recorder := &durableVideoAuditRecorder{failures: 1}
	service := &Service{mediaJobs: repository, audits: recorder}
	if err := service.RecoverVideoJobs(context.Background()); err == nil {
		t.Fatal("first durable audit failure was ignored")
	}
	if repository.job.UsageRecordedAt != nil {
		t.Fatal("usage was marked before durable audit commit")
	}
	if err := service.RecoverVideoJobs(context.Background()); err != nil {
		t.Fatal(err)
	}
	if repository.job.UsageRecordedAt == nil || recorder.calls != 2 {
		t.Fatalf("recordedAt = %v, audit calls = %d", repository.job.UsageRecordedAt, recorder.calls)
	}
	if recorder.last.EventID != "video_usage_video_usage_recovery" || recorder.last.EstimatedCostInUSDTicks <= 0 || recorder.last.MediaInputImages != 2 {
		t.Fatalf("audit = %#v", recorder.last)
	}
}

func TestVideoEditRouteUsesResolvedUpstreamInsteadOfPublicName(t *testing.T) {
	routes := []model.Route{
		{ID: 1, PublicID: "grok-imagine-video", Provider: account.ProviderBuild, UpstreamModel: "grok-imagine-video"},
		{ID: 2, PublicID: "company-video-editor", Provider: account.ProviderConsole, UpstreamModel: "grok-imagine-video"},
		{ID: 3, PublicID: "company-video-editor", Provider: account.ProviderConsole, UpstreamModel: "grok-imagine-video-1.5"},
	}
	compatible, err := routesForVideoOperation(routes, provider.VideoOperationEdit)
	if err != nil {
		t.Fatal(err)
	}
	if len(compatible) != 1 || compatible[0].ID != 2 {
		t.Fatalf("compatible routes = %#v", compatible)
	}
	if _, err := routesForVideoOperation(routes[:1], provider.VideoOperationExtend); !errors.Is(err, ErrVideoOperationUnsupported) {
		t.Fatalf("unsupported route error = %v", err)
	}
}

func TestVideoPricingLeavesUnmeasurableOperationsUnpriced(t *testing.T) {
	pricing, priced := resolveVideoPricing(provider.VideoOperationGenerate, "Console/grok-imagine-video", "720p", 6, 1)
	if !priced || pricing.CostInUSDTicks <= 0 {
		t.Fatalf("priced generation = %#v, priced=%v", pricing, priced)
	}
	if pricing, priced := resolveVideoPricing(provider.VideoOperationGenerate, "Console/grok-imagine-video", "", 6, 0); priced || pricing.CostInUSDTicks != 0 {
		t.Fatalf("generation without resolution = %#v, priced=%v", pricing, priced)
	}
	if pricing, priced := resolveVideoPricing(provider.VideoOperationExtend, "Console/grok-imagine-video", "", 6, 0); priced || pricing.CostInUSDTicks != 0 {
		t.Fatalf("extension without measurable input duration = %#v, priced=%v", pricing, priced)
	}
}

// 上游对 Console 视频的这两条限制原先只在 provider 层拦截，而生成接口是异步的，
// 客户端会先拿到 request_id 再从轮询里读到失败任务。入队前校验让错误立刻可见。
func TestVideoRouteParametersRejectConsoleReferenceLimits(t *testing.T) {
	// 实测：8 张 reference_images 上游回 400 "Too many reference images: 8. Maximum allowed is 7."
	if err := validateVideoRouteParameters(account.ProviderConsole, provider.VideoOperationGenerate, "grok-imagine-video-1.5", "720p", false, 8, 6); !errors.Is(err, ErrVideoParameterInvalid) {
		t.Fatalf("8 references error = %v", err)
	}
	if err := validateVideoRouteParameters(account.ProviderConsole, provider.VideoOperationGenerate, "grok-imagine-video-1.5", "720p", false, 7, 6); err != nil {
		t.Fatalf("7 references error = %v", err)
	}
	// 实测：grok-imagine-video 的 reference-to-video 回 400
	// "Duration 15s exceeds the maximum allowed for reference-to-video, which is 10s."
	if err := validateVideoRouteParameters(account.ProviderConsole, provider.VideoOperationGenerate, "grok-imagine-video", "720p", false, 1, 15); !errors.Is(err, ErrVideoParameterInvalid) {
		t.Fatalf("base model reference duration error = %v", err)
	}
	if err := validateVideoRouteParameters(account.ProviderConsole, provider.VideoOperationGenerate, "grok-imagine-video", "720p", false, 1, 10); err != nil {
		t.Fatalf("base model 10s reference error = %v", err)
	}
	// image-to-video（无 reference_images）与 1.5 都保持 15s。
	if err := validateVideoRouteParameters(account.ProviderConsole, provider.VideoOperationGenerate, "grok-imagine-video", "720p", true, 0, 15); err != nil {
		t.Fatalf("base model text/first-frame 15s error = %v", err)
	}
	if err := validateVideoRouteParameters(account.ProviderConsole, provider.VideoOperationGenerate, "grok-imagine-video-1.5", "720p", false, 2, 15); err != nil {
		t.Fatalf("1.5 multi-reference 15s error = %v", err)
	}
	// Build 使用相同的 1.5 上游模型名，但支持通用上限 8；不能因同名套用 Console 的 7 张限制。
	if err := validateVideoRouteParameters(account.ProviderBuild, provider.VideoOperationGenerate, "grok-imagine-video-1.5", "720p", false, 8, 15); err != nil {
		t.Fatalf("Build 1.5 references error = %v", err)
	}
	// Web 新协议只有文本生视频抓包证据；不能退回已删除的 media-post 旧链路。
	if err := validateVideoRouteParameters(account.ProviderWeb, provider.VideoOperationGenerate, "grok-imagine-video", "720p", false, 0, 15); err != nil {
		t.Fatalf("Web text video error = %v", err)
	}
	if err := validateVideoRouteParameters(account.ProviderWeb, provider.VideoOperationGenerate, "grok-imagine-video", "720p", true, 0, 6); !errors.Is(err, ErrVideoOperationUnsupported) {
		t.Fatalf("Web image video error = %v", err)
	}
	if err := validateVideoRouteParameters(account.ProviderWeb, provider.VideoOperationGenerate, "grok-imagine-video", "720p", false, 1, 6); !errors.Is(err, ErrVideoOperationUnsupported) {
		t.Fatalf("Web reference video error = %v", err)
	}
}

func TestRoutesForVideoParametersKeepsCompatibleSameNameProviders(t *testing.T) {
	routes := []model.Route{
		{ID: 1, PublicID: "shared-video", Provider: account.ProviderConsole, UpstreamModel: "grok-imagine-video-1.5"},
		{ID: 2, PublicID: "shared-video", Provider: account.ProviderBuild, UpstreamModel: "grok-imagine-video-1.5"},
	}
	compatible, err := routesForVideoParameters(routes, provider.VideoOperationGenerate, "720p", false, 8, 15)
	if err != nil {
		t.Fatal(err)
	}
	if len(compatible) != 1 || compatible[0].ID != 2 {
		t.Fatalf("compatible routes = %#v", compatible)
	}
	if _, err := routesForVideoParameters(routes[:1], provider.VideoOperationGenerate, "720p", false, 8, 15); !errors.Is(err, ErrVideoParameterInvalid) {
		t.Fatalf("Console-only invalid route error = %v", err)
	}
}

func TestCreateVideoAppliesRouteConstraintsAfterKeyEligibilityAndBeforeInputIO(t *testing.T) {
	routes := []model.Route{
		{ID: 1, PublicID: "shared-video", Provider: account.ProviderBuild, UpstreamModel: "grok-imagine-video-1.5", Capability: model.CapabilityResponses},
		{ID: 2, PublicID: "shared-video", Provider: account.ProviderBuild, UpstreamModel: "grok-imagine-video-1.5", Capability: model.CapabilityVideo},
		{ID: 3, PublicID: "shared-video", Provider: account.ProviderConsole, UpstreamModel: "grok-imagine-video-1.5", Capability: model.CapabilityVideo},
	}
	jobs := &videoUsageRepository{}
	assets := &videoAssetStoreStub{inputID: "unused", inputData: []byte("unused")}
	service := &Service{
		models:     &aliasRouteResolver{byPublic: map[string][]model.Route{"shared-video": routes}},
		clientKeys: clientkeyapp.NewService(nil, nil, nil, 60, 4, nil),
		providers:  provider.NewRegistry(consoleVideoAdmissionAdapter{}),
		mediaJobs:  jobs, mediaAssets: assets, mediaQueue: make(chan string, 1), mediaQueued: make(map[string]struct{}),
		logger: slog.Default(),
	}
	references := make([]string, provider.ConsoleVideoMaxReferenceImages+1)
	for index := range references {
		references[index] = VideoInputFileReference(fmt.Sprintf("unused_%d", index))
	}
	_, err := service.CreateVideo(context.Background(), VideoInput{
		PublicModel: "shared-video", Prompt: "animate", Duration: 6, Resolution: "720p",
		ReferenceURLs: references,
		ClientKey: clientkey.Key{
			ProviderScope: clientkey.ProviderScopeConsole,
			AllowedModels: []uint64{3},
		},
	})
	if !errors.Is(err, ErrVideoParameterInvalid) {
		t.Fatalf("CreateVideo error = %v", err)
	}
	if assets.openInputCalls != 0 || jobs.createCalls != 0 || len(service.mediaQueue) != 0 || len(service.mediaQueued) != 0 {
		t.Fatalf("side effects: input opens=%d job creates=%d queue=%d queued-set=%d", assets.openInputCalls, jobs.createCalls, len(service.mediaQueue), len(service.mediaQueued))
	}
}

func TestVideo1080pValidationUsesResolvedUpstreamModel(t *testing.T) {
	if err := validateVideoRouteParameters(account.ProviderConsole, provider.VideoOperationGenerate, "grok-imagine-video-1.5", "1080P", false, 0, 6); err != nil {
		t.Fatalf("1.5 text/image 1080p rejected: %v", err)
	}
	if err := validateVideoRouteParameters(account.ProviderConsole, provider.VideoOperationGenerate, "grok-imagine-video", "1080p", false, 0, 6); !errors.Is(err, ErrVideoOperationUnsupported) {
		t.Fatalf("legacy 1080p error = %v", err)
	}
	if err := validateVideoRouteParameters(account.ProviderConsole, provider.VideoOperationGenerate, "grok-imagine-video-1.5", "1080p", false, 1, 6); !errors.Is(err, ErrVideoOperationUnsupported) {
		t.Fatalf("reference 1080p error = %v", err)
	}
}

func TestEncodeVideoInputEnforcesPersistedLimit(t *testing.T) {
	// image_url and combined image_urls both store the same value, so the URL is counted twice.
	base := `{"image_url":"","image_urls":[""]}`
	overhead := len(base)
	urlLen := (media.MaxInputJSONBytes - overhead) / 2
	atLimit := strings.Repeat("A", urlLen)
	encoded, err := encodeVideoInput(atLimit, nil)
	if err != nil {
		t.Fatalf("encode at limit: %v", err)
	}
	if len(encoded) > media.MaxInputJSONBytes {
		t.Fatalf("encoded len=%d exceeds limit", len(encoded))
	}
	if _, err := encodeVideoInput(atLimit+"AA", nil); !errors.Is(err, ErrVideoInputTooLarge) {
		t.Fatalf("oversized input error = %v", err)
	}
}

func TestEncodeDecodeVideoInputPreservesImageAndReferences(t *testing.T) {
	encoded, err := encodeVideoInput("https://example.com/first.png", []string{"https://example.com/ref.png"})
	if err != nil {
		t.Fatal(err)
	}
	imageURL, refs := decodeVideoInputParts(encoded)
	if imageURL != "https://example.com/first.png" || len(refs) != 1 || refs[0] != "https://example.com/ref.png" {
		t.Fatalf("decoded split = %q %#v from %s", imageURL, refs, encoded)
	}

	encoded, err = encodeVideoInput("", []string{"https://example.com/ref-only.png"})
	if err != nil {
		t.Fatal(err)
	}
	imageURL, refs = decodeVideoInputParts(encoded)
	if imageURL != "" || len(refs) != 1 || refs[0] != "https://example.com/ref-only.png" {
		t.Fatalf("single reference decoded = %q %#v from %s", imageURL, refs, encoded)
	}

	imageURL, refs = decodeVideoInputParts(`{"image_urls":["https://legacy/one.png"]}`)
	if imageURL != "https://legacy/one.png" || len(refs) != 0 {
		t.Fatalf("legacy single = %q %#v", imageURL, refs)
	}
	imageURL, refs = decodeVideoInputParts(`{"image_urls":["https://legacy/a.png","https://legacy/b.png"]}`)
	if imageURL != "" || len(refs) != 2 || refs[0] != "https://legacy/a.png" || refs[1] != "https://legacy/b.png" {
		t.Fatalf("legacy multi = %q %#v", imageURL, refs)
	}
}

func TestEncodeDecodeVideoInputPreservesOperationAndReferenceAudio(t *testing.T) {
	encoded, err := encodeVideoInputFull(
		provider.VideoOperationGenerate,
		"",
		[]string{"https://example.com/ref.png"},
		[]string{"eve", " ara "},
		"",
	)
	if err != nil {
		t.Fatal(err)
	}
	imageURL, refs, audios, videoURL := decodeVideoInputDetailed(encoded)
	if imageURL != "" || videoURL != "" || len(refs) != 1 || refs[0] != "https://example.com/ref.png" || len(audios) != 2 || audios[0] != "eve" || audios[1] != "ara" {
		t.Fatalf("decoded reference input = image %q refs %#v audios %#v video %q from %s", imageURL, refs, audios, videoURL, encoded)
	}
	if operation := decodeVideoOperation(encoded); operation != provider.VideoOperationGenerate {
		t.Fatalf("generation operation = %q", operation)
	}

	encoded, err = encodeVideoInputFull(provider.VideoOperationExtend, "", nil, nil, media.InputReference("source-video"))
	if err != nil {
		t.Fatal(err)
	}
	if operation := decodeVideoOperation(encoded); operation != provider.VideoOperationExtend {
		t.Fatalf("extension operation = %q from %s", operation, encoded)
	}
	_, _, _, videoURL = decodeVideoInputDetailed(encoded)
	if videoURL != media.InputReference("source-video") {
		t.Fatalf("extension video = %q", videoURL)
	}

	if err := validateVideoReferenceAudios([]string{"eve", ""}); err == nil {
		t.Fatal("blank reference voice was accepted")
	}
	if err := validateVideoReferenceAudios([]string{"a", "b", "c", "d"}); err == nil {
		t.Fatal("too many reference voices were accepted")
	}
}

func TestRecoverVideoJobsRecordsFailedAuditWithEgress(t *testing.T) {
	completedAt := time.Now().UTC()
	nodeID := uint64(42)
	repository := &videoUsageRepository{job: media.Job{
		ID: "video_failed_recovery", RequestID: "request-failed-recovery",
		ClientKeyID: 1, ClientKeyName: "client", ClientIP: "203.0.113.9", AccountID: 2, AccountName: "account",
		Provider: "grok_web", Model: "grok-imagine-video", ModelRouteID: 3, UpstreamModel: "video",
		Seconds: 8, Quality: "720p", Status: media.StatusFailed, ErrorCode: "generation_failed", ErrorMessage: "upstream disconnected",
		EgressNodeID: &nodeID, EgressNodeName: "warp", EgressScope: "grok_web", EgressMode: "proxy",
		InputJSON: `{}`, CreatedAt: completedAt.Add(-time.Minute), CompletedAt: &completedAt,
	}}
	recorder := &durableVideoAuditRecorder{}
	service := &Service{mediaJobs: repository, audits: recorder}
	if err := service.RecoverVideoJobs(context.Background()); err != nil {
		t.Fatal(err)
	}
	if repository.job.UsageRecordedAt == nil || recorder.calls != 1 {
		t.Fatalf("recordedAt = %v, audit calls = %d", repository.job.UsageRecordedAt, recorder.calls)
	}
	if recorder.last.ClientIP != "203.0.113.9" || recorder.last.StatusCode != 502 || recorder.last.ErrorCode != "generation_failed" || recorder.last.EgressNodeID == nil || *recorder.last.EgressNodeID != nodeID || recorder.last.EgressNodeName != "warp" || recorder.last.EgressMode != audit.EgressModeProxy {
		t.Fatalf("audit = %#v", recorder.last)
	}
	if recorder.last.EstimatedCostInUSDTicks != 0 || recorder.last.MediaOutputSeconds != 0 {
		t.Fatalf("failed job was billed: %#v", recorder.last)
	}
}

func TestRecoverVideoJobsRecordsDetachedAccountSnapshot(t *testing.T) {
	completedAt := time.Now().UTC()
	repository := &videoUsageRepository{job: media.Job{
		ID: "video_detached_account", RequestID: "request-detached-account",
		ClientKeyID: 1, ClientKeyName: "client", AccountName: "deleted account",
		Provider: "grok_web", Model: "grok-imagine-video", ModelRouteID: 3, UpstreamModel: "video",
		Seconds: 8, Quality: "720p", Status: media.StatusFailed, ErrorCode: "generation_failed",
		InputJSON: `{}`, CreatedAt: completedAt.Add(-time.Minute), CompletedAt: &completedAt,
	}}
	recorder := &durableVideoAuditRecorder{}
	service := &Service{mediaJobs: repository, audits: recorder}
	if err := service.RecoverVideoJobs(context.Background()); err != nil {
		t.Fatal(err)
	}
	if recorder.last.AccountID != nil || recorder.last.AccountName != "deleted account" {
		t.Fatalf("detached account audit = %#v", recorder.last)
	}
}

func TestLogVideoGenerationFailurePreservesUpstreamDiagnostic(t *testing.T) {
	var output bytes.Buffer
	service := &Service{logger: slog.New(slog.NewTextHandler(&output, nil))}
	nodeID := uint64(7)
	service.logVideoGenerationFailure(media.Job{
		ID: "video_failure", RequestID: "request-failure", UpstreamModel: "grok-imagine-video",
		EgressNodeID: &nodeID, EgressNodeName: "proxy-1", EgressScope: "grok_web", EgressMode: "proxy",
	}, account.Credential{ID: 42, Provider: account.ProviderWeb}, videoStatusError{
		status:  http.StatusForbidden,
		message: "Grok Web 媒体上游返回 403: upload denied access_token=secret https://assets.grok.com/video?token=secret",
	})
	logLine := output.String()
	for _, expected := range []string{
		"msg=video_generation_failed", "job_id=video_failure", "request_id=request-failure",
		"account_id=42", "provider=grok_web", "upstream_status=403", "upload denied",
		"egress_node_id=7", "egress_node_name=proxy-1",
	} {
		if !strings.Contains(logLine, expected) {
			t.Fatalf("log missing %q: %s", expected, logLine)
		}
	}
	for _, secret := range []string{"access_token=secret", "token=secret"} {
		if strings.Contains(logLine, secret) {
			t.Fatalf("log exposed %q: %s", secret, logLine)
		}
	}
}

type videoStatusError struct {
	status  int
	message string
}

func (e videoStatusError) Error() string       { return e.message }
func (e videoStatusError) HTTPStatusCode() int { return e.status }

func TestVideoQueueIsBoundedAndDeduplicated(t *testing.T) {
	service := &Service{}
	service.ConfigureMedia(&videoUsageRepository{}, 1)
	capacity := cap(service.mediaQueue)
	for index := range capacity {
		if !service.enqueueVideoJob(fmt.Sprintf("video_%d", index)) {
			t.Fatalf("enqueue %d failed before capacity", index)
		}
	}
	if !service.enqueueVideoJob("video_0") {
		t.Fatal("duplicate queued job should be treated as accepted")
	}
	if service.enqueueVideoJob("video_overflow") {
		t.Fatal("queue accepted a job beyond its capacity")
	}
}

func TestPersistRemoteVideoRetriesSameResultWithoutRegeneration(t *testing.T) {
	adapter := &videoPersistAdapter{failures: 1}
	store := &videoAssetStoreStub{}
	service := &Service{mediaAssets: store}
	credential := account.Credential{ID: 42, Provider: account.ProviderWeb}
	result, err := service.persistRemoteVideo(context.Background(), "video_job", adapter, credential, provider.VideoResult{URL: "https://assets.grok.com/video.mp4", ContentType: "video/mp4"})
	if err != nil {
		t.Fatal(err)
	}
	if adapter.generateCalls != 0 || adapter.downloadCalls != 2 || adapter.lastCredentialID != credential.ID {
		t.Fatalf("generate=%d download=%d credential=%d", adapter.generateCalls, adapter.downloadCalls, adapter.lastCredentialID)
	}
	if store.saveCalls != 1 || result.AssetID != "vid_local" || result.ContentType != "video/mp4" {
		t.Fatalf("store calls=%d result=%#v", store.saveCalls, result)
	}
}

func TestResolveVideoInputFileReferenceToDataURI(t *testing.T) {
	raw := []byte("png-bytes")
	inputID := "input_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	store := &videoAssetStoreStub{inputID: inputID, inputData: raw}
	service := &Service{mediaAssets: store}
	reference := VideoInputFileReference(inputID)
	if err := service.validateVideoInputReferences(context.Background(), []string{reference}, "image"); err != nil {
		t.Fatal(err)
	}
	if err := service.validateVideoInputReferences(context.Background(), []string{reference}, "video"); !errors.Is(err, ErrVideoInputUnavailable) {
		t.Fatalf("image accepted as video input: %v", err)
	}
	resolved, err := service.resolveVideoInputReferences(context.Background(), []string{"https://example.com/a.png", reference}, "image")
	if err != nil {
		t.Fatal(err)
	}
	want := "data:image/png;base64," + base64.StdEncoding.EncodeToString(raw)
	if len(resolved) != 2 || resolved[0] != "https://example.com/a.png" || resolved[1] != want {
		t.Fatalf("resolved=%#v", resolved)
	}
	if err := service.validateVideoInputReferences(context.Background(), []string{VideoInputFileReference("missing")}, "image"); !errors.Is(err, ErrVideoInputUnavailable) {
		t.Fatalf("missing input error=%v", err)
	}
	store.inputSize = 20 << 20
	if err := service.validateVideoInputReferences(context.Background(), []string{reference, reference}, "image"); !errors.Is(err, ErrVideoInputTooLarge) {
		t.Fatalf("aggregate local input error=%v", err)
	}
}

func TestVideoInputMaterializationHasIndependentBulkhead(t *testing.T) {
	service := &Service{}
	service.ConfigureMedia(nil, 64)
	reference := VideoInputFileReference("input_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	releases := make([]func(), 0, videoInputMaterializeConcurrency)
	for range videoInputMaterializeConcurrency {
		release, err := service.acquireVideoInputSlot(context.Background(), []string{reference})
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := service.acquireVideoInputSlot(canceled, []string{reference}); !errors.Is(err, context.Canceled) {
		t.Fatalf("fifth local input acquire error=%v", err)
	}
	for _, release := range releases {
		release()
		release() // 释放函数必须可幂等调用。
	}
	if release, err := service.acquireVideoInputSlot(context.Background(), []string{"https://example.com/image.png"}); err != nil {
		t.Fatal(err)
	} else {
		release()
	}
}

type videoPersistAdapter struct {
	failures         int
	generateCalls    int
	downloadCalls    int
	lastCredentialID uint64
}

type consoleVideoAdmissionAdapter struct{}

func (consoleVideoAdmissionAdapter) Provider() account.Provider { return account.ProviderConsole }

func (consoleVideoAdmissionAdapter) GenerateVideo(context.Context, provider.VideoRequest) (provider.VideoResult, error) {
	return provider.VideoResult{}, errors.New("unexpected Console video generation")
}

func (a *videoPersistAdapter) Provider() account.Provider { return account.ProviderWeb }

func (a *videoPersistAdapter) GenerateVideo(context.Context, provider.VideoRequest) (provider.VideoResult, error) {
	a.generateCalls++
	return provider.VideoResult{}, errors.New("must not regenerate")
}

func (a *videoPersistAdapter) DownloadVideo(_ context.Context, credential account.Credential, _ string) (io.ReadCloser, string, int64, error) {
	a.downloadCalls++
	a.lastCredentialID = credential.ID
	if a.downloadCalls <= a.failures {
		return nil, "", 0, errors.New("temporary download failure")
	}
	return io.NopCloser(strings.NewReader("video")), "video/mp4", 5, nil
}

type videoAssetStoreStub struct {
	saveCalls      int
	openInputCalls int
	openAsset      media.Asset
	openData       []byte
	openErr        error
	inputID        string
	inputData      []byte
	inputSize      int64
	inputKind      string
	inputMIME      string
}

func (s *videoAssetStoreStub) SaveVideo(_ context.Context, jobID, contentType string, body io.Reader) (media.Asset, error) {
	s.saveCalls++
	if jobID != "video_job" {
		return media.Asset{}, fmt.Errorf("job ID = %s", jobID)
	}
	if contentType != "video/mp4" {
		return media.Asset{}, fmt.Errorf("content type = %s", contentType)
	}
	data, err := io.ReadAll(body)
	if err != nil || string(data) != "video" {
		return media.Asset{}, fmt.Errorf("video body = %q: %w", data, err)
	}
	return media.Asset{ID: "vid_local", Kind: "video", MIMEType: "video/mp4", SizeBytes: int64(len(data))}, nil
}

func (s *videoAssetStoreStub) OpenVideo(_ context.Context, id string) (media.Asset, io.ReadCloser, error) {
	if s.openErr != nil {
		return media.Asset{}, nil, s.openErr
	}
	if s.openAsset.ID == "" || id != s.openAsset.ID {
		return media.Asset{}, nil, errors.New("not implemented")
	}
	return s.openAsset, io.NopCloser(bytes.NewReader(s.openData)), nil
}

func (s *videoAssetStoreStub) OpenInputAsset(_ context.Context, id string) (media.Asset, io.ReadCloser, error) {
	s.openInputCalls++
	if id != s.inputID || len(s.inputData) == 0 {
		return media.Asset{}, nil, errors.New("not implemented")
	}
	size := s.inputSize
	if size <= 0 {
		size = int64(len(s.inputData))
	}
	kind := s.inputKind
	if kind == "" {
		kind = "image"
	}
	mimeType := s.inputMIME
	if mimeType == "" {
		mimeType = "image/png"
	}
	return media.Asset{ID: id, Kind: kind, MIMEType: mimeType, SizeBytes: size}, io.NopCloser(bytes.NewReader(s.inputData)), nil
}

func (*videoAssetStoreStub) ReleaseInputAssets(context.Context, []string) error { return nil }

type durableVideoAuditRecorder struct {
	failures int
	calls    int
	last     audit.Record
}

func (r *durableVideoAuditRecorder) Create(context.Context, audit.Record) error { return nil }

func (r *durableVideoAuditRecorder) CreateDurable(_ context.Context, value audit.Record) error {
	r.calls++
	r.last = value
	if r.calls <= r.failures {
		return errors.New("database unavailable")
	}
	return nil
}

type videoUsageRepository struct {
	job         media.Job
	createCalls int
}

func (r *videoUsageRepository) CreateMediaJob(_ context.Context, value media.Job) error {
	r.createCalls++
	r.job = value
	return nil
}

func (r *videoUsageRepository) GetMediaJob(context.Context, string, uint64) (media.Job, error) {
	return r.job, nil
}

func (r *videoUsageRepository) GetMediaJobsByIDs(context.Context, []string) ([]media.Job, error) {
	return []media.Job{r.job}, nil
}

func (r *videoUsageRepository) UpdateMediaJob(context.Context, media.Job) error { return nil }

func (r *videoUsageRepository) DeleteMediaJob(context.Context, string) error { return nil }

func (r *videoUsageRepository) ListMediaJobs(context.Context, repository.MediaJobListQuery) ([]media.Job, int64, error) {
	return nil, 0, nil
}

func (r *videoUsageRepository) SummarizeMediaJobs(context.Context) (repository.MediaJobStats, error) {
	return repository.MediaJobStats{}, nil
}

func (r *videoUsageRepository) ListRecoverableMediaJobs(context.Context, int) ([]media.Job, error) {
	return nil, nil
}

func (r *videoUsageRepository) ListUnrecordedTerminalMediaJobs(context.Context, int) ([]media.Job, error) {
	if r.job.UsageRecordedAt != nil || (r.job.Status != media.StatusCompleted && r.job.Status != media.StatusFailed) {
		return nil, nil
	}
	return []media.Job{r.job}, nil
}

func (r *videoUsageRepository) TryClaimMediaJob(context.Context, string, time.Time, time.Time, string) (media.Job, bool, error) {
	return media.Job{}, false, nil
}

func (r *videoUsageRepository) MarkMediaJobUsageRecorded(_ context.Context, _ string, recordedAt time.Time) error {
	r.job.UsageRecordedAt = &recordedAt
	return nil
}

func TestResolveVideoAuditStatusCodePrefersUpstream429(t *testing.T) {
	status429 := http.StatusTooManyRequests
	job := media.Job{Status: media.StatusFailed, ErrorCode: "generation_failed", ErrorMessage: "Console 媒体上游返回 429: Too many requests"}
	if got := resolveVideoAuditStatusCode(job, 0, nil); got != http.StatusTooManyRequests {
		t.Fatalf("message status = %d", got)
	}
	if got := resolveVideoAuditStatusCode(job, http.StatusTooManyRequests, nil); got != http.StatusTooManyRequests {
		t.Fatalf("explicit status = %d", got)
	}
	attempts := []audit.Attempt{{UpstreamStatusCode: &status429}}
	job.ErrorMessage = "wrapped"
	if got := resolveVideoAuditStatusCode(job, 0, attempts); got != http.StatusTooManyRequests {
		t.Fatalf("attempt status = %d", got)
	}
	job.ErrorCode = "rate_limited"
	job.ErrorMessage = ""
	if got := resolveVideoAuditStatusCode(job, 0, nil); got != http.StatusTooManyRequests {
		t.Fatalf("code status = %d", got)
	}
}

func TestVideoAttemptPolicyStandaloneAndUnlimited(t *testing.T) {
	service := &Service{}
	service.UpdateMaxAttempts(3)
	service.UpdateVideoMaxAttempts(0)
	policy := service.videoAttemptPolicy()
	if policy.unlimited || policy.limit != 999 {
		t.Fatalf("legacy zero policy = %#v", policy)
	}
	service.UpdateVideoMaxAttempts(-1)
	policy = service.videoAttemptPolicy()
	if !policy.unlimited {
		t.Fatalf("unlimited video policy = %#v", policy)
	}
	service.UpdateVideoMaxAttempts(5)
	policy = service.videoAttemptPolicy()
	if policy.unlimited || policy.limit != 5 {
		t.Fatalf("standalone policy = %#v", policy)
	}
}

type videoCreateFailoverAdapter struct {
	mu       sync.Mutex
	failures map[uint64]int
	status   int
	attempts []uint64
}

func (a *videoCreateFailoverAdapter) Provider() account.Provider { return account.ProviderWeb }

func (a *videoCreateFailoverAdapter) Definition() provider.Definition {
	definition := testConversationDefinition(account.ProviderWeb)
	definition.Media.VideoGeneration = true
	return definition
}

func (a *videoCreateFailoverAdapter) GenerateVideo(_ context.Context, request provider.VideoRequest) (provider.VideoResult, error) {
	a.mu.Lock()
	a.attempts = append(a.attempts, request.Credential.ID)
	remaining := a.failures[request.Credential.ID]
	if remaining > 0 {
		a.failures[request.Credential.ID] = remaining - 1
	}
	a.mu.Unlock()
	if remaining > 0 {
		if a.status == 0 {
			return provider.VideoResult{}, errors.New("unclassified create failure")
		}
		return provider.VideoResult{}, provider.WrapVideoStage(provider.VideoStageCreate, a.status, videoHTTPStatusError{status: a.status})
	}
	return provider.VideoResult{AssetID: "video_asset_00001", ContentType: "video/mp4"}, nil
}

func (a *videoCreateFailoverAdapter) Attempts() []uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]uint64(nil), a.attempts...)
}

type videoHTTPStatusError struct{ status int }

func (e videoHTTPStatusError) Error() string       { return http.StatusText(e.status) }
func (e videoHTTPStatusError) HTTPStatusCode() int { return e.status }

func TestVideoWebForbiddenRetriesPinnedAccountOnceThenFailsOver(t *testing.T) {
	ctx := context.Background()
	database, err := relational.OpenSQLite(ctx, filepath.Join(t.TempDir(), "video-retry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.InitializeSchema(ctx); err != nil {
		t.Fatal(err)
	}

	accountRepo := relational.NewAccountRepository(database)
	modelRepo := relational.NewModelRepository(database)
	auditRepo := relational.NewAuditRepository(database)
	mediaRepo := relational.NewMediaJobRepository(database)
	keyRepo := relational.NewClientKeyRepository(database)
	key, err := keyRepo.Create(ctx, clientkey.Key{
		Name: "video-test", Prefix: "video-test", SecretHash: strings.Repeat("a", 64),
		EncryptedSecret: "encrypted", Enabled: true, RPMLimit: 60, MaxConcurrent: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	createAccount := func(name string, priority int) account.Credential {
		credential, _, createErr := accountRepo.UpsertByIdentity(ctx, account.Credential{
			Provider: account.ProviderWeb, AuthType: account.AuthTypeSSO, WebTier: account.WebTierSuper,
			Name: name, SourceKey: name, EncryptedAccessToken: name + "-token", ExpiresAt: time.Now().Add(time.Hour),
			Enabled: true, AuthStatus: account.AuthStatusActive, Priority: priority, MaxConcurrent: 1,
		})
		if createErr != nil {
			t.Fatal(createErr)
		}
		return credential
	}
	first := createAccount("first", 200)
	second := createAccount("second", 100)
	if err := modelRepo.UpsertDiscovered(ctx, account.ProviderWeb, []string{"grok-imagine-video"}); err != nil {
		t.Fatal(err)
	}
	for _, accountID := range []uint64{first.ID, second.ID} {
		if err := modelRepo.ReplaceAccountCapabilities(ctx, accountID, []string{"grok-imagine-video"}, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	route, err := modelRepo.GetByProviderUpstream(ctx, account.ProviderWeb, "grok-imagine-video")
	if err != nil {
		t.Fatal(err)
	}

	adapter := &videoCreateFailoverAdapter{
		failures: map[uint64]int{first.ID: 2},
		status:   http.StatusForbidden,
	}
	registry := provider.NewRegistry(adapter)
	sticky := memory.NewStickyStore()
	accountService := accountapp.NewService(accountRepo, auditRepo, memory.NewDeviceSessionStore(), sticky, registry, testCipher(t), nil)
	selector := NewSelector(accountRepo, memory.NewConcurrencyLimiter(), sticky, registry, time.Hour, time.Second, time.Minute)
	service := NewService(modelRepo, auditRepo, accountService, clientkeyapp.NewService(keyRepo, nil, nil, 60, 4, nil), registry, selector, nil, 3)
	service.ConfigureMedia(mediaRepo, 1)
	service.UpdateVideoMaxAttempts(10)

	now := time.Now().UTC()
	job := media.Job{
		ID: "video_forbidden_retry", RequestID: "request-video-retry", ClientKeyID: key.ID, ClientKeyName: key.Name,
		AccountID: first.ID, AccountName: first.Name, Provider: string(account.ProviderWeb),
		Model: route.PublicID, ModelRouteID: route.ID, UpstreamModel: route.UpstreamModel,
		Operation: provider.VideoOperationGenerate, Prompt: "test", Seconds: 5, Quality: "720p",
		Status: media.StatusInProgress, InputJSON: `{}`, CreatedAt: now, UpdatedAt: now,
	}
	if err := mediaRepo.CreateMediaJob(ctx, job); err != nil {
		t.Fatal(err)
	}
	service.runVideoJob(ctx, job, route)

	if attempts := adapter.Attempts(); len(attempts) != 3 || attempts[0] != first.ID || attempts[1] != first.ID || attempts[2] != second.ID {
		t.Fatalf("video attempts = %#v, want first, first, second", attempts)
	}
	stored, err := mediaRepo.GetMediaJob(ctx, job.ID, job.ClientKeyID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != media.StatusCompleted || stored.AccountID != second.ID || stored.ResultAssetID != "video_asset_00001" {
		t.Fatalf("completed job = %#v", stored)
	}

	adapter.mu.Lock()
	adapter.failures = map[uint64]int{first.ID: 1}
	adapter.status = 0
	adapter.attempts = nil
	adapter.mu.Unlock()
	unknownJob := job
	unknownJob.ID = "video_unclassified_failure"
	unknownJob.RequestID = "request-video-unclassified"
	unknownJob.AccountID = first.ID
	unknownJob.AccountName = first.Name
	unknownJob.Status = media.StatusInProgress
	unknownJob.Progress = 0
	unknownJob.ResultAssetID = ""
	unknownJob.ContentType = ""
	unknownJob.CompletedAt = nil
	unknownJob.CreatedAt = time.Now().UTC()
	unknownJob.UpdatedAt = unknownJob.CreatedAt
	if err := mediaRepo.CreateMediaJob(ctx, unknownJob); err != nil {
		t.Fatal(err)
	}
	service.runVideoJob(ctx, unknownJob, route)
	if attempts := adapter.Attempts(); len(attempts) != 1 || attempts[0] != first.ID {
		t.Fatalf("unclassified failure attempts = %#v, want pinned account once", attempts)
	}
	stored, err = mediaRepo.GetMediaJob(ctx, unknownJob.ID, unknownJob.ClientKeyID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != media.StatusFailed || stored.AccountID != first.ID {
		t.Fatalf("unclassified failed job = %#v", stored)
	}
}

// The initial creation path (CreateVideoJob) always scopes account selection
// to the requesting client key's AccountScope. This confirms the retry path
// inside runVideoJob does not silently widen that scope when the originally
// pinned account fails: a key restricted to Super-tier accounts must never
// fail over to a Free-tier account, even though one is available in the pool.
func TestVideoRetryDoesNotEscapeClientKeyAccountScope(t *testing.T) {
	ctx := context.Background()
	database, err := relational.OpenSQLite(ctx, filepath.Join(t.TempDir(), "video-retry-scope.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.InitializeSchema(ctx); err != nil {
		t.Fatal(err)
	}

	accountRepo := relational.NewAccountRepository(database)
	modelRepo := relational.NewModelRepository(database)
	auditRepo := relational.NewAuditRepository(database)
	mediaRepo := relational.NewMediaJobRepository(database)
	keyRepo := relational.NewClientKeyRepository(database)
	key, err := keyRepo.Create(ctx, clientkey.Key{
		Name: "video-scope-test", Prefix: "video-scope-test", SecretHash: strings.Repeat("b", 64),
		EncryptedSecret: "encrypted", Enabled: true, RPMLimit: 60, MaxConcurrent: 4,
		// Restricted to Super-tier Web accounts only.
		ProviderScope: clientkey.ProviderScopeWeb, TierScope: clientkey.TierScopeSuper,
	})
	if err != nil {
		t.Fatal(err)
	}
	createAccount := func(name string, tier account.WebTier, priority int) account.Credential {
		credential, _, createErr := accountRepo.UpsertByIdentity(ctx, account.Credential{
			Provider: account.ProviderWeb, AuthType: account.AuthTypeSSO, WebTier: tier,
			Name: name, SourceKey: name, EncryptedAccessToken: name + "-token", ExpiresAt: time.Now().Add(time.Hour),
			Enabled: true, AuthStatus: account.AuthStatusActive, Priority: priority, MaxConcurrent: 1,
		})
		if createErr != nil {
			t.Fatal(createErr)
		}
		return credential
	}
	// pinned is the Super-tier account the job was originally created against
	// (in scope); outOfScope is a Free-tier account that must never be used
	// for this key, even as a failover target.
	pinned := createAccount("pinned-super", account.WebTierSuper, 200)
	outOfScope := createAccount("free-out-of-scope", account.WebTierBasic, 100)
	if err := modelRepo.UpsertDiscovered(ctx, account.ProviderWeb, []string{"grok-imagine-video"}); err != nil {
		t.Fatal(err)
	}
	for _, accountID := range []uint64{pinned.ID, outOfScope.ID} {
		if err := modelRepo.ReplaceAccountCapabilities(ctx, accountID, []string{"grok-imagine-video"}, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	route, err := modelRepo.GetByProviderUpstream(ctx, account.ProviderWeb, "grok-imagine-video")
	if err != nil {
		t.Fatal(err)
	}

	// The pinned account always fails (forbidden), forcing the retry path to
	// look for a replacement. Without the fix, that replacement search ignores
	// the client key's scope entirely and would pick the Free-tier account.
	adapter := &videoCreateFailoverAdapter{
		failures: map[uint64]int{pinned.ID: 999},
		status:   http.StatusForbidden,
	}
	registry := provider.NewRegistry(adapter)
	sticky := memory.NewStickyStore()
	accountService := accountapp.NewService(accountRepo, auditRepo, memory.NewDeviceSessionStore(), sticky, registry, testCipher(t), nil)
	selector := NewSelector(accountRepo, memory.NewConcurrencyLimiter(), sticky, registry, time.Hour, time.Second, time.Minute)
	service := NewService(modelRepo, auditRepo, accountService, clientkeyapp.NewService(keyRepo, nil, nil, 60, 4, nil), registry, selector, nil, 3)
	service.ConfigureMedia(mediaRepo, 1)
	service.UpdateVideoMaxAttempts(3)

	now := time.Now().UTC()
	job := media.Job{
		ID: "video_scope_retry", RequestID: "request-video-scope-retry", ClientKeyID: key.ID, ClientKeyName: key.Name,
		AccountID: pinned.ID, AccountName: pinned.Name, Provider: string(account.ProviderWeb),
		Model: route.PublicID, ModelRouteID: route.ID, UpstreamModel: route.UpstreamModel,
		Operation: provider.VideoOperationGenerate, Prompt: "test", Seconds: 5, Quality: "720p",
		Status: media.StatusInProgress, InputJSON: `{}`, CreatedAt: now, UpdatedAt: now,
	}
	t.Run("worker shutdown during key lookup preserves recovery", func(t *testing.T) {
		shutdownJob := job
		shutdownJob.ID = "video_scope_worker_shutdown"
		shutdownJob.RequestID = "request-video-scope-worker-shutdown"
		if err := mediaRepo.CreateMediaJob(ctx, shutdownJob); err != nil {
			t.Fatal(err)
		}
		workerCtx, stopWorker := context.WithCancel(ctx)
		stopWorker()
		service.runVideoJob(workerCtx, shutdownJob, route)

		stored, err := mediaRepo.GetMediaJob(ctx, shutdownJob.ID, key.ID)
		if err != nil {
			t.Fatal(err)
		}
		if stored.Status != media.StatusInProgress || stored.LeaseUntil == nil || !stored.LeaseUntil.After(time.Now().UTC()) {
			t.Fatalf("job must remain eligible for recovery after worker shutdown, got %#v", stored)
		}
		if stored.ErrorCode != "" || stored.ErrorMessage != "" || stored.CompletedAt != nil || stored.UsageRecordedAt != nil {
			t.Fatalf("worker shutdown must not finalize the job, got %#v", stored)
		}
		if attempts := adapter.Attempts(); len(attempts) != 0 {
			t.Fatalf("worker shutdown must not invoke the upstream, got attempts %#v", attempts)
		}
	})

	if err := mediaRepo.CreateMediaJob(ctx, job); err != nil {
		t.Fatal(err)
	}
	service.runVideoJob(ctx, job, route)

	for _, attemptedAccountID := range adapter.Attempts() {
		if attemptedAccountID == outOfScope.ID {
			t.Fatalf("out-of-scope Free-tier account %d was used for a key scoped to Super tier only", outOfScope.ID)
		}
	}
	stored, err := mediaRepo.GetMediaJob(ctx, job.ID, job.ClientKeyID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != media.StatusFailed {
		t.Fatalf("expected the job to fail rather than complete via an out-of-scope account, got %#v", stored)
	}
}

func TestEncodeDecodeVideoInputExtendedPreservesLastFrameAndKeyframes(t *testing.T) {
	encoded, err := encodeVideoInputExtended(
		provider.VideoOperationGenerate,
		" https://example.com/start.png ",
		[]string{"https://example.com/ref.png"},
		[]string{"eve"},
		" https://example.com/end.png ",
		[]provider.VideoKeyframe{
			{ImageURL: " https://example.com/k0.png ", TimestampS: 0},
			{ImageURL: "https://example.com/k1.png", TimestampS: 2.5},
		},
		"",
	)
	if err != nil {
		t.Fatal(err)
	}
	imageURL, refs, audios, lastFrameURL, keyframes, videoURL := decodeVideoInputExtended(encoded)
	if imageURL != "https://example.com/start.png" || lastFrameURL != "https://example.com/end.png" || videoURL != "" {
		t.Fatalf("decoded frames = image=%q last=%q video=%q", imageURL, lastFrameURL, videoURL)
	}
	if len(refs) != 1 || refs[0] != "https://example.com/ref.png" || len(audios) != 1 || audios[0] != "eve" {
		t.Fatalf("decoded refs=%#v audios=%#v", refs, audios)
	}
	if len(keyframes) != 2 || keyframes[0].ImageURL != "https://example.com/k0.png" || keyframes[0].TimestampS != 0 ||
		keyframes[1].ImageURL != "https://example.com/k1.png" || keyframes[1].TimestampS != 2.5 {
		t.Fatalf("decoded keyframes = %#v", keyframes)
	}
	all := decodeVideoInput(encoded)
	wantAll := []string{
		"https://example.com/start.png",
		"https://example.com/ref.png",
		"https://example.com/end.png",
		"https://example.com/k0.png",
		"https://example.com/k1.png",
	}
	if len(all) != len(wantAll) {
		t.Fatalf("decodeVideoInput len=%d (%#v), want %d (%#v)", len(all), all, len(wantAll), wantAll)
	}
	for i := range wantAll {
		if all[i] != wantAll[i] {
			t.Fatalf("decodeVideoInput[%d] = %q, want %q", i, all[i], wantAll[i])
		}
	}

	// last_frame-only and keyframes-only payloads must stay structured instead of falling back to legacy image_urls.
	lastOnly, err := encodeVideoInputExtended(provider.VideoOperationGenerate, "", nil, nil, "https://example.com/only-end.png", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	img, r, _, lf, kfs, _ := decodeVideoInputExtended(lastOnly)
	if img != "" || len(r) != 0 || lf != "https://example.com/only-end.png" || len(kfs) != 0 {
		t.Fatalf("last_frame-only decode = img=%q refs=%#v lf=%q kfs=%#v", img, r, lf, kfs)
	}

	kfOnly, err := encodeVideoInputExtended(provider.VideoOperationGenerate, "", nil, nil, "", []provider.VideoKeyframe{{ImageURL: "https://example.com/only-kf.png", TimestampS: 1.25}}, "")
	if err != nil {
		t.Fatal(err)
	}
	img, r, _, lf, kfs, _ = decodeVideoInputExtended(kfOnly)
	if img != "" || len(r) != 0 || lf != "" || len(kfs) != 1 || kfs[0].ImageURL != "https://example.com/only-kf.png" || kfs[0].TimestampS != 1.25 {
		t.Fatalf("keyframes-only decode = img=%q refs=%#v lf=%q kfs=%#v", img, r, lf, kfs)
	}
}

func TestResolveVideoJobInputsExtendedMaterializesLastFrameAndKeyframes(t *testing.T) {
	raw := []byte("png-frame-bytes")
	inputID := "input_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	store := &videoAssetStoreStub{inputID: inputID, inputData: raw}
	service := &Service{mediaAssets: store}
	localRef := VideoInputFileReference(inputID)

	encoded, err := encodeVideoInputExtended(
		provider.VideoOperationGenerate,
		"https://example.com/start.png",
		nil,
		nil,
		localRef,
		[]provider.VideoKeyframe{
			{ImageURL: "https://example.com/mid.png", TimestampS: 1.5},
			{ImageURL: localRef, TimestampS: 4.0},
		},
		"",
	)
	if err != nil {
		t.Fatal(err)
	}

	img, refs, audios, lastFrame, keyframes, videoURL, err := service.resolveVideoJobInputsExtended(context.Background(), provider.VideoOperationGenerate, encoded)
	if err != nil {
		t.Fatal(err)
	}
	wantDataURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(raw)
	if img != "https://example.com/start.png" || len(refs) != 0 || len(audios) != 0 || videoURL != "" {
		t.Fatalf("unexpected resolved base fields: img=%q refs=%#v audios=%#v video=%q", img, refs, audios, videoURL)
	}
	if lastFrame != wantDataURI {
		t.Fatalf("resolved last_frame = %q, want %q", lastFrame, wantDataURI)
	}
	if len(keyframes) != 2 ||
		keyframes[0].ImageURL != "https://example.com/mid.png" || keyframes[0].TimestampS != 1.5 ||
		keyframes[1].ImageURL != wantDataURI || keyframes[1].TimestampS != 4.0 {
		t.Fatalf("resolved keyframes = %#v", keyframes)
	}
}

func TestValidateVideoKeyframesAndRoutesForVideoFrameControls(t *testing.T) {
	if err := validateVideoKeyframes([]provider.VideoKeyframe{{ImageURL: "https://example.com/k.png", TimestampS: 0}}); err != nil {
		t.Fatalf("valid zero timestamp rejected: %v", err)
	}
	for _, bad := range []provider.VideoKeyframe{
		{ImageURL: "", TimestampS: 1},
		{ImageURL: "   ", TimestampS: 1},
		{ImageURL: "https://example.com/k.png", TimestampS: -0.1},
		{ImageURL: "https://example.com/k.png", TimestampS: math.NaN()},
		{ImageURL: "https://example.com/k.png", TimestampS: math.Inf(1)},
		{ImageURL: "https://example.com/k.png", TimestampS: math.Inf(-1)},
	} {
		if err := validateVideoKeyframes([]provider.VideoKeyframe{bad}); !errors.Is(err, ErrVideoParameterInvalid) {
			t.Fatalf("validateVideoKeyframes(%#v) = %v, want ErrVideoParameterInvalid", bad, err)
		}
	}

	routes := []model.Route{
		{ID: 1, PublicID: "shared-video", Provider: account.ProviderConsole, UpstreamModel: "grok-imagine-video-1.5"},
		{ID: 2, PublicID: "shared-video", Provider: account.ProviderBuild, UpstreamModel: "grok-imagine-video-1.5"},
		{ID: 3, PublicID: "shared-video", Provider: account.ProviderWeb, UpstreamModel: "grok-imagine-video"},
	}
	filtered, err := routesForVideoFrameControls(routes, provider.VideoOperationGenerate, true, false)
	if err != nil {
		t.Fatalf("routesForVideoFrameControls mixed error: %v", err)
	}
	if len(filtered) != 1 || filtered[0].Provider != account.ProviderBuild {
		t.Fatalf("filtered routes = %#v, want Build only", filtered)
	}
	if _, err := routesForVideoFrameControls(routes[:1], provider.VideoOperationGenerate, false, true); !errors.Is(err, ErrVideoOperationUnsupported) {
		t.Fatalf("Console-only keyframes error = %v, want ErrVideoOperationUnsupported", err)
	}
	unchanged, err := routesForVideoFrameControls(routes, provider.VideoOperationGenerate, false, false)
	if err != nil || len(unchanged) != len(routes) {
		t.Fatalf("unchanged routes = %#v, err = %v", unchanged, err)
	}
}

type buildVideoCaptureAdapter struct {
	mu       sync.Mutex
	requests []provider.VideoRequest
}

func (a *buildVideoCaptureAdapter) Provider() account.Provider { return account.ProviderBuild }

func (a *buildVideoCaptureAdapter) Definition() provider.Definition {
	return provider.Definition{
		Provider:          account.ProviderBuild,
		ModelNamespace:    account.ProviderBuild.ModelNamespace(),
		ModelCatalog:      provider.ModelCatalogRemote,
		ModelCapabilities: []model.Capability{model.CapabilityVideo},
		Quota:             provider.QuotaBilling,
		Credential:        provider.CredentialSurface{AuthType: account.AuthTypeOAuth},
		Media:             provider.MediaSurface{VideoGeneration: true},
	}
}

func (a *buildVideoCaptureAdapter) GenerateVideo(_ context.Context, request provider.VideoRequest) (provider.VideoResult, error) {
	a.mu.Lock()
	a.requests = append(a.requests, request)
	a.mu.Unlock()
	return provider.VideoResult{AssetID: "vid_build_frames", ContentType: "video/mp4"}, nil
}

func (a *buildVideoCaptureAdapter) Requests() []provider.VideoRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]provider.VideoRequest(nil), a.requests...)
}

func TestCreateAndRunVideoJobForwardsLastFrameAndKeyframesToProvider(t *testing.T) {
	ctx := context.Background()
	database, err := relational.OpenSQLite(ctx, filepath.Join(t.TempDir(), "video-frames.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.InitializeSchema(ctx); err != nil {
		t.Fatal(err)
	}

	cipher := testCipher(t)
	accountRepo := relational.NewAccountRepository(database)
	modelRepo := relational.NewModelRepository(database)
	auditRepo := relational.NewAuditRepository(database)
	mediaRepo := relational.NewMediaJobRepository(database)
	keyRepo := relational.NewClientKeyRepository(database)
	key, err := keyRepo.Create(ctx, clientkey.Key{
		Name: "video-frames", Prefix: "video-frames", SecretHash: strings.Repeat("d", 64),
		EncryptedSecret: "encrypted", Enabled: true, RPMLimit: 60, MaxConcurrent: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	encryptedToken, err := cipher.Encrypt("build-token")
	if err != nil {
		t.Fatal(err)
	}
	cred, _, err := accountRepo.UpsertByIdentity(ctx, account.Credential{
		Provider: account.ProviderBuild, AuthType: account.AuthTypeOAuth,
		Name: "build-video", SourceKey: "build-video", EncryptedAccessToken: encryptedToken,
		ExpiresAt: time.Now().Add(time.Hour), Enabled: true, AuthStatus: account.AuthStatusActive,
		Priority: 100, MaxConcurrent: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := modelRepo.UpsertDiscovered(ctx, account.ProviderBuild, []string{"grok-imagine-video-1.5"}); err != nil {
		t.Fatal(err)
	}
	if err := modelRepo.ReplaceAccountCapabilities(ctx, cred.ID, []string{"grok-imagine-video-1.5"}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	route, err := modelRepo.GetByProviderUpstream(ctx, account.ProviderBuild, "grok-imagine-video-1.5")
	if err != nil {
		t.Fatal(err)
	}

	inputID := "input_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
	rawFrame := []byte("frame-png")
	assetStore := &videoAssetStoreStub{inputID: inputID, inputData: rawFrame}
	adapter := &buildVideoCaptureAdapter{}
	registry := provider.NewRegistry(adapter)
	sticky := memory.NewStickyStore()
	accountService := accountapp.NewService(accountRepo, auditRepo, memory.NewDeviceSessionStore(), sticky, registry, cipher, nil)
	selector := NewSelector(accountRepo, memory.NewConcurrencyLimiter(), sticky, registry, time.Hour, time.Second, time.Minute)
	service := NewService(modelRepo, auditRepo, accountService, clientkeyapp.NewService(keyRepo, nil, nil, 60, 4, nil), registry, selector, nil, 1)
	service.ConfigureMedia(mediaRepo, 1)
	service.ConfigureMediaAssets(assetStore)

	// Exceeding total image ceiling (image + last_frame + 7 keyframes = 9 > 8) fails before enqueueing.
	tooManyKeyframes := make([]provider.VideoKeyframe, 7)
	for i := range tooManyKeyframes {
		tooManyKeyframes[i] = provider.VideoKeyframe{ImageURL: fmt.Sprintf("https://example.com/%d.png", i), TimestampS: float64(i)}
	}
	if _, err := service.CreateVideo(ctx, VideoInput{
		RequestID: "req-too-many", ClientKey: key, PublicModel: "grok-imagine-video-1.5",
		Prompt: "too many", Duration: 8, AspectRatio: "16:9", Resolution: "720p",
		ImageURL: "https://example.com/start.png", LastFrameURL: "https://example.com/end.png", Keyframes: tooManyKeyframes,
	}); !errors.Is(err, ErrVideoParameterInvalid) {
		t.Fatalf("too many images err = %v, want ErrVideoParameterInvalid", err)
	}

	// Create valid job with image + last_frame + 2 keyframes (1 remote URL + 1 local file_id).
	job, err := service.CreateVideo(ctx, VideoInput{
		RequestID: "req-frames-ok", ClientKey: key, PublicModel: "grok-imagine-video-1.5",
		Prompt: "cinematic morph", Duration: 8, AspectRatio: "16:9", Resolution: "720p",
		ImageURL:     "https://example.com/start.png",
		LastFrameURL: "https://example.com/end.png",
		Keyframes: []provider.VideoKeyframe{
			{ImageURL: "https://example.com/mid.png", TimestampS: 2.0},
			{ImageURL: VideoInputFileReference(inputID), TimestampS: 5.5},
		},
	})
	if err != nil {
		t.Fatalf("CreateVideo: %v", err)
	}
	if job.InputImageCount != 4 {
		t.Fatalf("job.InputImageCount = %d, want 4", job.InputImageCount)
	}

	service.runVideoJob(ctx, job, route)

	requests := adapter.Requests()
	if len(requests) != 1 {
		t.Fatalf("GenerateVideo calls = %d, want 1", len(requests))
	}
	got := requests[0]
	wantDataURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(rawFrame)
	if got.ImageURL != "https://example.com/start.png" || got.LastFrameURL != "https://example.com/end.png" {
		t.Fatalf("forwarded frames = image=%q last_frame=%q", got.ImageURL, got.LastFrameURL)
	}
	if len(got.Keyframes) != 2 ||
		got.Keyframes[0].ImageURL != "https://example.com/mid.png" || got.Keyframes[0].TimestampS != 2.0 ||
		got.Keyframes[1].ImageURL != wantDataURI || got.Keyframes[1].TimestampS != 5.5 {
		t.Fatalf("forwarded keyframes = %#v", got.Keyframes)
	}
	stored, err := mediaRepo.GetMediaJob(ctx, job.ID, key.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != media.StatusCompleted || stored.ResultAssetID != "vid_build_frames" {
		t.Fatalf("stored job = %#v", stored)
	}
}
