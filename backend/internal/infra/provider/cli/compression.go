package cli

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/sync/singleflight"

	"github.com/chenyme/grok2api/backend/internal/domain/account"
	infraegress "github.com/chenyme/grok2api/backend/internal/infra/egress"
)

const (
	buildAcceptEncodingHeader = "gzip, br, deflate"
	buildZstdMinRequestBytes  = 64 * 1024
	settingsProbeCacheTTL     = 30 * time.Minute
	settingsProbeFailureTTL   = time.Minute
	settingsProbeTimeout      = 5 * time.Second
	settingsProbeMaxBodyBytes = 1 << 20
)

var (
	zstdEncoderOnce sync.Once
	zstdEncoder     *zstd.Encoder
	zstdEncoderErr  error
)

func sharedZstdEncoder() (*zstd.Encoder, error) {
	zstdEncoderOnce.Do(func() {
		// zstd.SpeedDefault maps to zstd level 3, matching xai-grok-sampler request_compression.rs.
		zstdEncoder, zstdEncoderErr = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	})
	return zstdEncoder, zstdEncoderErr
}

// compressRequestBodyZstd compresses body with zstd level 3 when it meets the
// 64 KiB threshold and compression strictly reduces payload size. Any error
// fails open and returns the original uncompressed bytes.
func compressRequestBodyZstd(body []byte) ([]byte, bool) {
	if len(body) < buildZstdMinRequestBytes {
		return body, false
	}
	encoder, err := sharedZstdEncoder()
	if err != nil || encoder == nil {
		return body, false
	}
	compressed := encoder.EncodeAll(body, make([]byte, 0, len(body)/2))
	if len(compressed) == 0 || len(compressed) >= len(body) {
		return body, false
	}
	return compressed, true
}

// decodeCompressedResponse transparently stream-decompresses gzip, br, and
// deflate (RFC 1950 zlib with RFC 1951 raw flate fallback) response bodies,
// closing both decoder(s) and underlying resp.Body on Close and removing
// Content-Encoding and Content-Length.
func decodeCompressedResponse(response *http.Response) error {
	if response == nil || response.Body == nil {
		return nil
	}
	encodings := parseContentEncodings(response.Header.Values("Content-Encoding"))
	if len(encodings) == 0 {
		return nil
	}
	body := response.Body
	decoded := false
	// RFC 9110: Content-Encoding lists codings in the order applied; decode in reverse.
	for i := len(encodings) - 1; i >= 0; i-- {
		encoding := encodings[i]
		switch encoding {
		case "", "identity":
			continue
		case "gzip", "x-gzip":
			reader, err := gzip.NewReader(body)
			if err != nil {
				_ = body.Close()
				return err
			}
			body = &multiCloserReadCloser{Reader: reader, closers: []io.Closer{reader, body}}
			decoded = true
		case "br":
			reader := brotli.NewReader(body)
			body = &multiCloserReadCloser{Reader: reader, closers: []io.Closer{body}}
			decoded = true
		case "deflate":
			reader, err := newDeflateReadCloser(body)
			if err != nil {
				_ = body.Close()
				return err
			}
			body = reader
			decoded = true
		default:
			// Preserve unrecognized encodings untouched if no inner layer was unwrapped.
			if decoded {
				response.Body = body
				response.Header.Del("Content-Length")
				response.ContentLength = -1
			}
			return nil
		}
	}
	if !decoded {
		return nil
	}
	response.Body = body
	response.Header.Del("Content-Encoding")
	response.Header.Del("Content-Length")
	response.ContentLength = -1
	response.Uncompressed = true
	return nil
}

func parseContentEncodings(values []string) []string {
	var encodings []string
	for _, headerValue := range values {
		for _, part := range strings.Split(headerValue, ",") {
			token := strings.ToLower(strings.TrimSpace(part))
			if token != "" {
				encodings = append(encodings, token)
			}
		}
	}
	return encodings
}

// newDeflateReadCloser decodes RFC 1950 zlib-wrapped deflate streams and falls
// back to RFC 1951 raw flate when the peer omits the zlib header.
func newDeflateReadCloser(source io.ReadCloser) (io.ReadCloser, error) {
	recorder := &prefixRecorderReader{source: source, recording: true}
	zlibReader, err := zlib.NewReader(recorder)
	if err == nil {
		recorder.stopRecording()
		return &multiCloserReadCloser{Reader: zlibReader, closers: []io.Closer{zlibReader, source}}, nil
	}
	recorder.stopRecording()
	if len(recorder.buf) == 0 {
		if errors.Is(err, io.EOF) {
			return &multiCloserReadCloser{Reader: bytes.NewReader(nil), closers: []io.Closer{source}}, nil
		}
		return nil, err
	}
	replay := io.MultiReader(bytes.NewReader(recorder.buf), source)
	flateReader := flate.NewReader(replay)
	return &multiCloserReadCloser{Reader: flateReader, closers: []io.Closer{flateReader, source}}, nil
}

type prefixRecorderReader struct {
	source    io.Reader
	recording bool
	buf       []byte
}

func (r *prefixRecorderReader) Read(p []byte) (int, error) {
	n, err := r.source.Read(p)
	if n > 0 && r.recording {
		r.buf = append(r.buf, p[:n]...)
	}
	return n, err
}

func (r *prefixRecorderReader) stopRecording() {
	r.recording = false
}

type multiCloserReadCloser struct {
	io.Reader
	closers   []io.Closer
	closeOnce sync.Once
	closeErr  error
}

func (b *multiCloserReadCloser) Close() error {
	b.closeOnce.Do(func() {
		for _, closer := range b.closers {
			if closer == nil {
				continue
			}
			if err := closer.Close(); err != nil && b.closeErr == nil {
				b.closeErr = err
			}
		}
	})
	return b.closeErr
}

type settingsEncodingEntry struct {
	supportsZstd bool
	expiresAt    time.Time
}

type settingsProbeFunc func(ctx context.Context, baseURL string, credential account.Credential, accessToken string) (bool, error)

type settingsEncodingCache struct {
	mu       sync.RWMutex
	entries  map[string]settingsEncodingEntry
	inflight singleflight.Group
	now      func() time.Time
	probe    settingsProbeFunc
	disabled atomic.Bool
}

func newSettingsEncodingCache(probe settingsProbeFunc) *settingsEncodingCache {
	return &settingsEncodingCache{
		entries: make(map[string]settingsEncodingEntry),
		now:     time.Now,
		probe:   probe,
	}
}

func (c *settingsEncodingCache) SetDisabled(disabled bool) {
	if c == nil {
		return
	}
	c.disabled.Store(disabled)
}

func (c *settingsEncodingCache) SeedOrigin(baseURL string, supportsZstd bool, ttl time.Duration) {
	if c == nil {
		return
	}
	origin, ok := normalizedURLOrigin(baseURL)
	if !ok {
		return
	}
	if ttl <= 0 {
		ttl = settingsProbeCacheTTL
	}
	c.mu.Lock()
	c.entries[origin] = settingsEncodingEntry{
		supportsZstd: supportsZstd,
		expiresAt:    c.currentTime().Add(ttl),
	}
	c.mu.Unlock()
}

func (c *settingsEncodingCache) currentTime() time.Time {
	if c != nil && c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *settingsEncodingCache) supportsZstd(ctx context.Context, baseURL string, credential account.Credential, accessToken string) bool {
	if c == nil || c.disabled.Load() || c.probe == nil {
		return false
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	origin, ok := normalizedURLOrigin(baseURL)
	if !ok {
		return false
	}
	now := c.currentTime()
	if entry, found := c.get(origin); found && now.Before(entry.expiresAt) {
		return entry.supportsZstd
	}
	value, _, _ := c.inflight.Do(origin, func() (any, error) {
		now := c.currentTime()
		if entry, found := c.get(origin); found && now.Before(entry.expiresAt) {
			return entry.supportsZstd, nil
		}
		supported, err := c.probe(ctx, baseURL, credential, accessToken)
		ttl := settingsProbeCacheTTL
		if err != nil {
			supported = false
			ttl = settingsProbeFailureTTL
		}
		c.mu.Lock()
		c.entries[origin] = settingsEncodingEntry{
			supportsZstd: supported,
			expiresAt:    c.currentTime().Add(ttl),
		}
		c.mu.Unlock()
		return supported, nil
	})
	supported, _ := value.(bool)
	return supported
}

func (c *settingsEncodingCache) get(origin string) (settingsEncodingEntry, bool) {
	c.mu.RLock()
	entry, ok := c.entries[origin]
	c.mu.RUnlock()
	return entry, ok
}

func (a *Adapter) originSupportsZstdRequestEncoding(ctx context.Context, baseURL string, credential account.Credential, accessToken string) bool {
	if a == nil || a.settingsEncodings == nil || !a.isProxyPlane(baseURL) {
		return false
	}
	return a.settingsEncodings.supportsZstd(ctx, baseURL, credential, accessToken)
}

func (a *Adapter) probeSettingsZstdSupport(_ context.Context, baseURL string, credential account.Credential, accessToken string) (bool, error) {
	if a == nil || a.http == nil {
		return false, errors.New("http client unavailable")
	}
	endpoint := a.urlWithBase(baseURL, "/settings")
	if !a.isProxyPlane(endpoint) {
		return false, nil
	}
	// Detach from per-request physical-call trace and cancellation so a single
	// cancelled caller neither aborts a singleflight probe nor distorts
	// inference physical-call accounting, while staying strictly bounded by 5s.
	probeCtx, cancel := context.WithTimeout(infraegress.WithCredential(context.Background(), credential), settingsProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, err
	}
	if err := a.applyHeadersWithOptions(req, credential, accessToken, "", "", buildHeaderOptions{
		clientIdentifier: true,
		clientMode:       true,
		proxyUserID:      true,
		proxyEmail:       true,
	}); err != nil {
		return false, err
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return false, err
	}
	if err := decodeCompressedResponse(resp); err != nil {
		return false, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, settingsProbeMaxBodyBytes))
	if err != nil {
		return false, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Errorf("settings probe status %d", resp.StatusCode)
	}
	var payload struct {
		AcceptRequestEncodings []string `json:"accept_request_encodings"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return false, err
	}
	for _, encoding := range payload.AcceptRequestEncodings {
		if strings.EqualFold(strings.TrimSpace(encoding), "zstd") {
			return true, nil
		}
	}
	return false, nil
}
