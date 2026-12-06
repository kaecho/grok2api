package buildversioncheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	settingsapp "github.com/chenyme/grok2api/backend/internal/application/settings"
	"github.com/chenyme/grok2api/backend/internal/infra/config"
	"golang.org/x/sync/singleflight"
)

const (
	DefaultPrimaryURL    = "https://x.ai/cli/stable"
	DefaultGCSURL        = "https://storage.googleapis.com/grok-build-public-artifacts/cli/stable"
	DefaultNPMURL        = "https://registry.npmjs.org/-/package/@xai-official/grok/dist-tags"
	DefaultCheckInterval = 6 * time.Hour

	defaultHTTPTimeout  = 10 * time.Second
	maxResponseBytes    = 64 << 10
	maxPlainTextBytes   = 64
	maxSyncAttempts     = 3
	defaultShellPrefix  = "grok-shell/"
	defaultPlatformInfo = " (linux; x86_64)"
)

type Status string

const (
	StatusIdle  Status = "idle"
	StatusOK    Status = "ok"
	StatusError Status = "error"
)

// Snapshot 表示上游 Grok Build 稳定客户端版本的最近一次检查结果。
type Snapshot struct {
	ClientVersion string     `json:"clientVersion"`
	UserAgent     string     `json:"userAgent"`
	Source        string     `json:"source"`
	CheckedAt     *time.Time `json:"checkedAt,omitempty"`
	Status        Status     `json:"status"`
	Error         string     `json:"error,omitempty"`
}

// EndpointKind 定义上游版本端点的响应格式。
type EndpointKind string

const (
	EndpointPlainText   EndpointKind = "plain_text"
	EndpointNPMDistTags EndpointKind = "npm_dist_tags"
)

// Endpoint 定义一个上游稳定版本查询源。
type Endpoint struct {
	Name string
	URL  string
	Kind EndpointKind
}

// DefaultEndpoints 返回按优先级排序的官方上游稳定版本端点列表。
func DefaultEndpoints() []Endpoint {
	return []Endpoint{
		{Name: "x.ai/cli/stable", URL: DefaultPrimaryURL, Kind: EndpointPlainText},
		{Name: "storage.googleapis.com/grok-build-public-artifacts/cli/stable", URL: DefaultGCSURL, Kind: EndpointPlainText},
		{Name: "registry.npmjs.org/@xai-official/grok", URL: DefaultNPMURL, Kind: EndpointNPMDistTags},
	}
}

// SettingsStore 定义版本自动同步所需的运行设置读写能力。
type SettingsStore interface {
	Get() settingsapp.Snapshot
	UpdateProviderBuildClientVersion(ctx context.Context, expectedRevision uint64, clientVersion, userAgent string) (settingsapp.Snapshot, error)
	ReloadPersisted(ctx context.Context) error
}

// CheckResult 聚合一次上游检查及其是否触发设置同步的结果。
type CheckResult struct {
	Upstream      Snapshot
	Applied       bool
	ProviderBuild settingsapp.ProviderBuildConfig
}

// Option 用于定制 Service 的依赖（主要用于单测注入）。
type Option func(*Service)

func WithHTTPClient(client *http.Client) Option {
	return func(s *Service) {
		if client != nil {
			s.client = client
		}
	}
}

func WithEndpoints(endpoints []Endpoint) Option {
	return func(s *Service) {
		if len(endpoints) > 0 {
			s.endpoints = append([]Endpoint(nil), endpoints...)
		}
	}
}

func WithNow(now func() time.Time) Option {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}

func WithLogger(logger *slog.Logger) Option {
	return func(s *Service) {
		if logger != nil {
			s.logger = logger
		}
	}
}

// WithUserAgent 设置显式出站 User-Agent 覆盖（主要用于单测注入）。
// 未设置时默认使用当前运行时配置中的 ProviderBuild.UserAgent 或 grok-shell 默认 UA。
func WithUserAgent(userAgent string) Option {
	return func(s *Service) {
		if trimmed := strings.TrimSpace(userAgent); trimmed != "" {
			s.userAgent = trimmed
		}
	}
}

// Service 负责查询 Grok Build 上游最新稳定客户端版本并执行受保护的自动同步。
type Service struct {
	client    *http.Client
	endpoints []Endpoint
	settings  SettingsStore
	logger    *slog.Logger
	now       func() time.Time
	userAgent string

	mu       sync.RWMutex
	snapshot Snapshot
	checks   singleflight.Group
}

func NewService(settings SettingsStore, options ...Option) *Service {
	service := &Service{
		client:    &http.Client{Timeout: defaultHTTPTimeout},
		endpoints: DefaultEndpoints(),
		settings:  settings,
		logger:    slog.Default(),
		now:       time.Now,
		snapshot: Snapshot{
			Status: StatusIdle,
		},
	}
	for _, option := range options {
		if option != nil {
			option(service)
		}
	}
	return service
}

func (s *Service) requestUserAgent() string {
	if explicit := strings.TrimSpace(s.userAgent); explicit != "" {
		return explicit
	}
	if s.settings != nil {
		pb := s.settings.Get().Config.ProviderBuild
		if ua := strings.TrimSpace(pb.UserAgent); ua != "" {
			return ua
		}
		if ver := strings.TrimSpace(pb.ClientVersion); ver != "" {
			return DefaultUserAgent(ver)
		}
	}
	return DefaultUserAgent(config.RecommendedBuildClientVersion)
}

// DefaultUserAgent 构造指定版本对应的默认 Linux x86_64 grok-shell User-Agent。
func DefaultUserAgent(version string) string {
	return defaultShellPrefix + strings.TrimSpace(version) + defaultPlatformInfo
}

// SyncUserAgentVersion 在保持自定义 UA 和平台后缀的前提下同步 grok-shell 版本号。
func SyncUserAgentVersion(currentUA, oldVer, newVer string) string {
	ua := strings.TrimSpace(currentUA)
	oldVer = strings.TrimSpace(oldVer)
	newVer = strings.TrimSpace(newVer)
	if newVer == "" {
		return ua
	}
	if ua == "" {
		return DefaultUserAgent(newVer)
	}
	if !strings.HasPrefix(ua, defaultShellPrefix) {
		return ua
	}
	rest := strings.TrimPrefix(ua, defaultShellPrefix)
	tokenEnd := strings.IndexAny(rest, " \t(")
	var token, suffix string
	if tokenEnd == -1 {
		token = rest
	} else {
		token = rest[:tokenEnd]
		suffix = rest[tokenEnd:]
	}
	if token == "" {
		return ua
	}
	if (oldVer != "" && token == oldVer) || isSemverToken(token) {
		return defaultShellPrefix + newVer + suffix
	}
	return ua
}

// IsStrictSemver 判断字符串是否为严格的 X.Y.Z 语义化版本号（不含 v 前缀或预发布后缀）。
func IsStrictSemver(value string) bool {
	_, ok := parseStrictSemver(strings.TrimSpace(value))
	return ok
}

// ShouldAutoSync 按受保护规则判断是否允许从 currentVersion 自动升级到 latestVersion。
// 仅在双方均为严格 X.Y.Z、主版本一致且 latest > current 时返回 true。
func ShouldAutoSync(currentVersion, latestVersion string) bool {
	reason := autoSyncSkipReason(currentVersion, latestVersion)
	return reason == ""
}

func autoSyncSkipReason(currentVersion, latestVersion string) string {
	current, ok := parseStrictSemver(strings.TrimSpace(currentVersion))
	if !ok {
		return "current_not_strict_semver"
	}
	latest, ok := parseStrictSemver(strings.TrimSpace(latestVersion))
	if !ok {
		return "latest_not_strict_semver"
	}
	if latest.major != current.major {
		return "major_version_mismatch"
	}
	if compareStrictSemver(latest, current) <= 0 {
		return "not_newer"
	}
	return ""
}

// Snapshot 返回当前缓存的上游版本检查快照。
func (s *Service) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneSnapshot(s.snapshot)
}

// Check 执行一次 singleflight 去重的上游稳定版本拉取并更新快照。
// 拉取失败时保留上一次成功获取的版本信息，同时将状态设为 error。
func (s *Service) Check(ctx context.Context) Snapshot {
	result, _, _ := s.checks.Do("stable", func() (any, error) {
		fetched, err := s.fetchStable(ctx)
		checkedAt := s.now().UTC()

		s.mu.Lock()
		defer s.mu.Unlock()
		s.snapshot.CheckedAt = &checkedAt
		if err != nil {
			s.snapshot.Status = StatusError
			s.snapshot.Error = err.Error()
			return cloneSnapshot(s.snapshot), nil
		}
		s.snapshot = Snapshot{
			ClientVersion: fetched.Version,
			UserAgent:     DefaultUserAgent(fetched.Version),
			Source:        fetched.Source,
			CheckedAt:     &checkedAt,
			Status:        StatusOK,
		}
		return cloneSnapshot(s.snapshot), nil
	})
	return cloneSnapshot(result.(Snapshot))
}

// CheckAndAutoSync 检查上游版本，并在开启自动同步且通过同主版本单调递增保护时持久化更新。
func (s *Service) CheckAndAutoSync(ctx context.Context) (CheckResult, error) {
	return s.CheckAndSync(ctx, false)
}

// CheckAndSync 执行一次上游检查；若 forceApply 为 true，或开启了自动同步且通过保护规则，
// 则通过运行设置服务原子持久化并热加载更新后的客户端版本和 User-Agent。
func (s *Service) CheckAndSync(ctx context.Context, forceApply bool) (CheckResult, error) {
	upstream := s.Check(ctx)
	if s.settings == nil {
		return CheckResult{Upstream: upstream}, nil
	}
	current := s.settings.Get().Config.ProviderBuild
	if upstream.Status != StatusOK || !IsStrictSemver(upstream.ClientVersion) {
		return CheckResult{Upstream: upstream, Applied: false, ProviderBuild: current}, nil
	}

	latestVer := upstream.ClientVersion
	for attempt := range maxSyncAttempts {
		snapshot := s.settings.Get()
		pb := snapshot.Config.ProviderBuild
		if !forceApply {
			if !pb.AutoSyncClientVersion {
				return CheckResult{Upstream: upstream, Applied: false, ProviderBuild: pb}, nil
			}
			if reason := autoSyncSkipReason(pb.ClientVersion, latestVer); reason != "" {
				if reason != "not_newer" || strings.TrimSpace(pb.ClientVersion) != latestVer {
					s.logger.Info("provider_build_auto_sync_skipped",
						"reason", reason,
						"current_version", pb.ClientVersion,
						"upstream_version", latestVer,
						"source", upstream.Source,
					)
				}
				return CheckResult{Upstream: upstream, Applied: false, ProviderBuild: pb}, nil
			}
		}

		nextUA := SyncUserAgentVersion(pb.UserAgent, pb.ClientVersion, latestVer)
		if strings.TrimSpace(pb.ClientVersion) == latestVer && strings.TrimSpace(pb.UserAgent) == nextUA {
			return CheckResult{Upstream: upstream, Applied: false, ProviderBuild: pb}, nil
		}

		updated, err := s.settings.UpdateProviderBuildClientVersion(ctx, snapshot.Revision, latestVer, nextUA)
		if err == nil {
			s.logger.Info("provider_build_client_version_synced",
				"from_version", pb.ClientVersion,
				"to_version", latestVer,
				"source", upstream.Source,
				"force_apply", forceApply,
			)
			return CheckResult{
				Upstream:      upstream,
				Applied:       true,
				ProviderBuild: updated.Config.ProviderBuild,
			}, nil
		}
		if errors.Is(err, settingsapp.ErrConflict) && attempt+1 < maxSyncAttempts {
			if reloadErr := s.settings.ReloadPersisted(ctx); reloadErr != nil {
				s.logger.Warn("provider_build_sync_reload_failed", "error", reloadErr)
			}
			continue
		}
		s.logger.Warn("provider_build_client_version_sync_failed",
			"to_version", latestVer,
			"force_apply", forceApply,
			"error", err,
		)
		return CheckResult{Upstream: upstream, Applied: false, ProviderBuild: pb}, err
	}

	return CheckResult{
		Upstream:      upstream,
		Applied:       false,
		ProviderBuild: s.settings.Get().Config.ProviderBuild,
	}, settingsapp.ErrConflict
}

type fetchedVersion struct {
	Version string
	Source  string
}

func (s *Service) fetchStable(ctx context.Context) (fetchedVersion, error) {
	if len(s.endpoints) == 0 {
		return fetchedVersion{}, errors.New("未配置上游版本检查端点")
	}
	var errs []string
	for _, endpoint := range s.endpoints {
		if err := ctx.Err(); err != nil {
			return fetchedVersion{}, err
		}
		version, err := s.fetchEndpoint(ctx, endpoint)
		if err == nil {
			return fetchedVersion{Version: version, Source: endpoint.Name}, nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", endpoint.Name, err))
	}
	return fetchedVersion{}, fmt.Errorf("检查 Grok Build 上游版本失败（%s）", strings.Join(errs, "; "))
}

func (s *Service) fetchEndpoint(ctx context.Context, endpoint Endpoint) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.URL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", s.requestUserAgent())
	switch endpoint.Kind {
	case EndpointNPMDistTags:
		req.Header.Set("Accept", "application/json")
	default:
		req.Header.Set("Accept", "text/plain")
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return "", fmt.Errorf("读取响应失败: %w", err)
	}
	if len(data) > maxResponseBytes {
		return "", errors.New("响应体积超过安全上限")
	}

	var version string
	switch endpoint.Kind {
	case EndpointPlainText:
		version = strings.TrimSpace(string(data))
		if version == "" || len(version) > maxPlainTextBytes {
			return "", errors.New("版本文本为空或超过长度限制")
		}
	case EndpointNPMDistTags:
		var payload struct {
			Latest string `json:"latest"`
		}
		if err := json.Unmarshal(data, &payload); err != nil {
			return "", fmt.Errorf("解析 JSON 失败: %w", err)
		}
		version = strings.TrimSpace(payload.Latest)
		if version == "" || len(version) > maxPlainTextBytes {
			return "", errors.New("dist-tags.latest 为空或超过长度限制")
		}
	default:
		return "", fmt.Errorf("不支持的端点类型: %s", endpoint.Kind)
	}

	if !IsStrictSemver(version) {
		return "", fmt.Errorf("版本号格式无效: %q", truncateRunes(version, 32))
	}
	return version, nil
}

type strictSemver struct {
	major uint64
	minor uint64
	patch uint64
}

func parseStrictSemver(value string) (strictSemver, bool) {
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return strictSemver{}, false
	}
	var numbers [3]uint64
	for i, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return strictSemver{}, false
		}
		for j := 0; j < len(part); j++ {
			if part[j] < '0' || part[j] > '9' {
				return strictSemver{}, false
			}
		}
		parsed, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return strictSemver{}, false
		}
		numbers[i] = parsed
	}
	return strictSemver{major: numbers[0], minor: numbers[1], patch: numbers[2]}, true
}

func compareStrictSemver(left, right strictSemver) int {
	for _, pair := range [][2]uint64{
		{left.major, right.major},
		{left.minor, right.minor},
		{left.patch, right.patch},
	} {
		if pair[0] < pair[1] {
			return -1
		}
		if pair[0] > pair[1] {
			return 1
		}
	}
	return 0
}

func isSemverToken(token string) bool {
	if _, ok := parseStrictSemver(token); ok {
		return true
	}
	base, pre, ok := strings.Cut(token, "-")
	if !ok || pre == "" {
		return false
	}
	_, validBase := parseStrictSemver(base)
	return validBase
}

func truncateRunes(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}

func cloneSnapshot(value Snapshot) Snapshot {
	if value.CheckedAt != nil {
		checkedAt := *value.CheckedAt
		value.CheckedAt = &checkedAt
	}
	return value
}
