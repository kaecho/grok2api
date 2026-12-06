package buildtransport

import (
	"errors"
	"net/http"
	"time"

	"golang.org/x/net/http2"
)

const (
	// IdleConnTimeout aligns pooled idle connection lifetime with the official
	// Grok Build Sampler HTTP client (pool_idle_timeout = 90s).
	IdleConnTimeout = 90 * time.Second
	// HTTP2ReadIdleTimeout and HTTP2PingTimeout match the official Grok Build
	// Sampler HTTP/2 keepalive settings (15s interval / 5s timeout) so idle
	// connections are actively probed instead of silently going stale.
	HTTP2ReadIdleTimeout = 15 * time.Second
	HTTP2PingTimeout     = 5 * time.Second
)

// ConfigureHTTP2Health enables active PING health checks on a Build transport.
// It must be called after proxy and dialer options have been applied.
func ConfigureHTTP2Health(transport *http.Transport) (*http2.Transport, error) {
	if transport == nil {
		return nil, errors.New("Build HTTP transport is nil")
	}
	h2, err := http2.ConfigureTransports(transport)
	if err != nil {
		return nil, err
	}
	h2.ReadIdleTimeout = HTTP2ReadIdleTimeout
	h2.PingTimeout = HTTP2PingTimeout
	return h2, nil
}
