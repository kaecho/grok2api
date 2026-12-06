package buildtransport

import (
	"net/http"
	"testing"
	"time"
)

func TestConfigureHTTP2HealthEnablesActivePing(t *testing.T) {
	if IdleConnTimeout != 90*time.Second || HTTP2ReadIdleTimeout != 15*time.Second || HTTP2PingTimeout != 5*time.Second {
		t.Fatalf("buildtransport timeouts = (idle=%s, readIdle=%s, ping=%s), want (90s, 15s, 5s)", IdleConnTimeout, HTTP2ReadIdleTimeout, HTTP2PingTimeout)
	}
	transport := &http.Transport{ForceAttemptHTTP2: true}
	h2, err := ConfigureHTTP2Health(transport)
	if err != nil {
		t.Fatal(err)
	}
	if h2.ReadIdleTimeout != 15*time.Second || h2.PingTimeout != 5*time.Second {
		t.Fatalf("HTTP/2 health = (%s, %s), want (15s, 5s)", h2.ReadIdleTimeout, h2.PingTimeout)
	}
	// Go 1.27 moved the HTTP/2 switch from TLSNextProto["h2"] to the public
	// Transport.Protocols field; accept whichever one is enabled.
	http2Enabled := transport.Protocols != nil && transport.Protocols.HTTP2()
	if !http2Enabled && transport.TLSNextProto["h2"] == nil {
		t.Fatal("HTTP/2 transport was not installed")
	}
}

func TestConfigureHTTP2HealthRejectsNilTransport(t *testing.T) {
	if _, err := ConfigureHTTP2Health(nil); err == nil {
		t.Fatal("nil transport was accepted")
	}
}
