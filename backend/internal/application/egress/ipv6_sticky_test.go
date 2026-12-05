package egress

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestExtractIPv6StickyBaseUsername(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{input: "emptysuns", want: "emptysuns"},
		{input: "emptysuns-random", want: "emptysuns"},
		{input: "emptysuns-sticky", want: "emptysuns"},
		{input: "emptysuns-sticky-oldkey", want: "emptysuns"},
		{input: "emptysuns-sticky-550e8400-e29b-41d4-a716-446655440000", want: "emptysuns"},
		{input: "my-app-sticky-abc", want: "my-app"},
		{input: "my-sticky-app-sticky-session.1", want: "my-sticky-app"},
		{input: "user-random-sticky", want: "user-random"},
		{input: "user-sticky-bad key", want: "user-sticky-bad key"},
	}
	for _, tc := range cases {
		if got := ExtractIPv6StickyBaseUsername(tc.input); got != tc.want {
			t.Errorf("ExtractIPv6StickyBaseUsername(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestValidateIPv6StickyKey(t *testing.T) {
	valid := map[string]string{
		"550E8400-E29B-41D4-A716-446655440000": "550e8400-e29b-41d4-a716-446655440000",
		"egress-probe":                         "egress-probe",
		"bootstrap":                            "bootstrap",
		"User.Key_01-abc":                      "user.key_01-abc",
		strings.Repeat("a", 64):                strings.Repeat("a", 64),
	}
	for raw, want := range valid {
		got, err := ValidateIPv6StickyKey(raw)
		if err != nil {
			t.Fatalf("ValidateIPv6StickyKey(%q) unexpected error: %v", raw, err)
		}
		if got != want {
			t.Errorf("ValidateIPv6StickyKey(%q) = %q, want %q", raw, got, want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"default",
		"DEFAULT",
		strings.Repeat("a", 65),
		"has space",
		"bad:colon",
		"bad@at",
		"bad/slash",
	}
	for _, raw := range invalid {
		if _, err := ValidateIPv6StickyKey(raw); !errors.Is(err, ErrInvalidIPv6StickyProxy) {
			t.Errorf("ValidateIPv6StickyKey(%q) err = %v, want ErrInvalidIPv6StickyProxy", raw, err)
		}
	}
}

func TestValidateIPv6StickyProxyURL(t *testing.T) {
	valid := []string{
		"socks5://emptysuns-sticky:emptysuns@129.152.5.138:1080",
		"socks5h://emptysuns:emptysuns@129.152.5.138:1080",
		"socks5://emptysuns-random:p%40ss%3A1@129.152.5.138:1080",
		"socks5://emptysuns-sticky-oldkey:secret@[2001:db8::1]:1080",
		"socks5://" + strings.Repeat("u", 211) + ":pass@127.0.0.1:1080",
	}
	for _, raw := range valid {
		if _, err := ValidateIPv6StickyProxyURL(raw); err != nil {
			t.Errorf("ValidateIPv6StickyProxyURL(%q) unexpected error: %v", raw, err)
		}
	}

	invalid := []string{
		"",
		"http://emptysuns:pass@129.152.5.138:8080",
		"https://emptysuns:pass@129.152.5.138:8443",
		"socks4://emptysuns:pass@129.152.5.138:1080",
		"socks4a://emptysuns:pass@129.152.5.138:1080",
		"trojan://pass@proxy.example:443?security=tls&sni=edge.example",
		"socks5://129.152.5.138:1080",
		"socks5://emptysuns@129.152.5.138:1080",
		"socks5://emptysuns:@129.152.5.138:1080",
		"socks5://:pass@129.152.5.138:1080",
		"socks5://emptysuns_{account}:pass@129.152.5.138:1080",
		"socks5://-sticky:pass@129.152.5.138:1080",
		"socks5://-random:pass@129.152.5.138:1080",
		"socks5://-sticky-abc:pass@129.152.5.138:1080",
		"socks5://emptysuns-sticky-:pass@129.152.5.138:1080",
		"socks5://" + strings.Repeat("u", 212) + ":pass@127.0.0.1:1080",
		"socks5://user:" + strings.Repeat("p", 256) + "@127.0.0.1:1080",
	}
	for _, raw := range invalid {
		if _, err := ValidateIPv6StickyProxyURL(raw); !errors.Is(err, ErrInvalidIPv6StickyProxy) {
			t.Errorf("ValidateIPv6StickyProxyURL(%q) err = %v, want ErrInvalidIPv6StickyProxy", raw, err)
		}
	}
}

func TestRenderIPv6StickyProxyURL(t *testing.T) {
	const uuidUpper = "550E8400-E29B-41D4-A716-446655440000"
	const uuidLower = "550e8400-e29b-41d4-a716-446655440000"

	cases := []struct {
		name     string
		rawURL   string
		key      string
		wantUser string
		wantPass string
		wantHost string
		wantSchm string
	}{
		{
			name:     "strips existing -sticky suffix without doubling",
			rawURL:   "socks5://emptysuns-sticky:emptysuns@129.152.5.138:1080",
			key:      uuidUpper,
			wantUser: "emptysuns-sticky-" + uuidLower,
			wantPass: "emptysuns",
			wantHost: "129.152.5.138:1080",
			wantSchm: "socks5",
		},
		{
			name:     "strips -random suffix and preserves special password chars",
			rawURL:   "socks5h://emptysuns-random:p%40ss%3A1%2F2@129.152.5.138:1080",
			key:      IPv6StickyProbeKey,
			wantUser: "emptysuns-sticky-egress-probe",
			wantPass: "p@ss:1/2",
			wantHost: "129.152.5.138:1080",
			wantSchm: "socks5h",
		},
		{
			name:     "replaces previous sticky key cleanly",
			rawURL:   "socks5://my-app-sticky-old.key:secret@proxy.example:1080",
			key:      IPv6StickyBootstrapKey,
			wantUser: "my-app-sticky-bootstrap",
			wantPass: "secret",
			wantHost: "proxy.example:1080",
			wantSchm: "socks5",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rendered, err := RenderIPv6StickyProxyURL(tc.rawURL, tc.key)
			if err != nil {
				t.Fatalf("RenderIPv6StickyProxyURL error: %v", err)
			}
			parsed, err := url.Parse(rendered)
			if err != nil {
				t.Fatalf("url.Parse(%q) error: %v", rendered, err)
			}
			if parsed.Scheme != tc.wantSchm || parsed.Host != tc.wantHost {
				t.Fatalf("rendered = %q, want scheme=%q host=%q", rendered, tc.wantSchm, tc.wantHost)
			}
			if parsed.User == nil || parsed.User.Username() != tc.wantUser {
				t.Fatalf("username = %q, want %q (rendered=%q)", parsed.User.Username(), tc.wantUser, rendered)
			}
			if gotPass, ok := parsed.User.Password(); !ok || gotPass != tc.wantPass {
				t.Fatalf("password = %q (ok=%v), want %q", gotPass, ok, tc.wantPass)
			}
		})
	}
}
