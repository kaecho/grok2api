package egress

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	ipv6StickySuffix        = "-sticky"
	ipv6RandomSuffix        = "-random"
	ipv6StickyDefaultKey    = "default"
	ipv6StickyMaxKeyLength  = 64
	ipv6StickyUUIDLength    = 36
	socks5MaxAuthFieldBytes = 255

	// IPv6StickyProbeKey is the dedicated non-default sticky key used when probing
	// an ipv6_sticky egress node.
	IPv6StickyProbeKey = "egress-probe"
	// IPv6StickyBootstrapKey is the sticky key used for pre-account bootstrap
	// requests (such as Build Device OAuth start/poll) that have no account ID yet.
	IPv6StickyBootstrapKey = "bootstrap"
)

// ErrInvalidIPv6StickyProxy marks proxy URL configuration errors specific to
// the ipv6-subnet-proxy sticky mode so HTTP handlers can emit a stable error code.
var ErrInvalidIPv6StickyProxy = errors.New("IPv6 粘性代理地址无效")

// ExtractIPv6StickyBaseUsername strips ipv6-subnet-proxy's `-random`, `-sticky`,
// or `-sticky-<validKey>` suffix using the proxy's exact `lastIndexOf("-sticky")`
// rule to recover the base authentication username.
func ExtractIPv6StickyBaseUsername(username string) string {
	if len(username) > len(ipv6RandomSuffix) && strings.HasSuffix(username, ipv6RandomSuffix) {
		return username[:len(username)-len(ipv6RandomSuffix)]
	}
	if markerAt := strings.LastIndex(username, ipv6StickySuffix); markerAt > 0 {
		suffix := username[markerAt+len(ipv6StickySuffix):]
		if suffix == "" {
			return username[:markerAt]
		}
		if strings.HasPrefix(suffix, "-") && isValidIPv6StickyKey(suffix[1:]) {
			return username[:markerAt]
		}
	}
	return username
}

// ValidateIPv6StickyKey validates and lowercases an ipv6-subnet-proxy sticky key.
// Keys must match ^[A-Za-z0-9._-]{1,64}$ and must never equal "default" (the
// shared un-keyed sticky bucket).
func ValidateIPv6StickyKey(key string) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(key))
	if !isValidIPv6StickyKey(normalized) {
		return "", fmt.Errorf("%w: 粘性代理标识仅允许 1 到 64 位字母、数字、点、下划线或连字符", ErrInvalidIPv6StickyProxy)
	}
	if normalized == ipv6StickyDefaultKey {
		return "", fmt.Errorf("%w: 粘性代理标识不能为保留值 default", ErrInvalidIPv6StickyProxy)
	}
	return normalized, nil
}

// ValidateIPv6StickyProxyURL verifies that raw is a valid SOCKS5/SOCKS5H proxy
// URL with non-empty username/password compatible with ipv6-subnet-proxy sticky
// credential rewriting (`<base>-sticky-<uuid>`).
func ValidateIPv6StickyProxyURL(raw string) (string, error) {
	normalized, err := NormalizeProxyURL(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidIPv6StickyProxy, err)
	}
	if normalized == "" {
		return "", fmt.Errorf("%w: IPv6 粘性代理模式必须配置 SOCKS5 代理地址", ErrInvalidIPv6StickyProxy)
	}
	if strings.Contains(normalized, ProxyAccountPlaceholder) {
		return "", fmt.Errorf("%w: IPv6 粘性代理模式不能使用 {account} 占位符", ErrInvalidIPv6StickyProxy)
	}
	parsed, err := url.Parse(normalized)
	if err != nil {
		return "", fmt.Errorf("%w: 代理地址格式无效", ErrInvalidIPv6StickyProxy)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "socks5" && scheme != "socks5h" {
		return "", fmt.Errorf("%w: IPv6 粘性代理模式仅支持 socks5:// 或 socks5h:// 协议", ErrInvalidIPv6StickyProxy)
	}
	if parsed.User == nil {
		return "", fmt.Errorf("%w: IPv6 粘性代理地址必须包含用户名和密码", ErrInvalidIPv6StickyProxy)
	}
	username := parsed.User.Username()
	password, hasPassword := parsed.User.Password()
	if strings.TrimSpace(username) == "" || !hasPassword || password == "" {
		return "", fmt.Errorf("%w: IPv6 粘性代理地址必须包含非空用户名和密码", ErrInvalidIPv6StickyProxy)
	}
	if len(password) > socks5MaxAuthFieldBytes {
		return "", fmt.Errorf("%w: SOCKS5 代理密码长度不能超过 255 字节", ErrInvalidIPv6StickyProxy)
	}
	if username == ipv6StickySuffix || username == ipv6RandomSuffix || strings.HasPrefix(username, ipv6StickySuffix+"-") || strings.HasSuffix(username, ipv6StickySuffix+"-") {
		return "", fmt.Errorf("%w: IPv6 粘性代理基础用户名无效", ErrInvalidIPv6StickyProxy)
	}
	base := ExtractIPv6StickyBaseUsername(username)
	if strings.TrimSpace(base) == "" {
		return "", fmt.Errorf("%w: IPv6 粘性代理基础用户名不能为空", ErrInvalidIPv6StickyProxy)
	}
	if len(base)+len(ipv6StickySuffix)+1+ipv6StickyUUIDLength > socks5MaxAuthFieldBytes {
		return "", fmt.Errorf("%w: 拼接 UUID 后的 SOCKS5 用户名超过 255 字节限制", ErrInvalidIPv6StickyProxy)
	}
	return normalized, nil
}

// RenderIPv6StickyProxyURL rewrites a validated ipv6-subnet-proxy SOCKS5 URL to
// authenticate with `<base>-sticky-<lowercaseKey>` while preserving scheme,
// password, host, and port.
func RenderIPv6StickyProxyURL(rawProxyURL, stickyKey string) (string, error) {
	normalizedURL, err := ValidateIPv6StickyProxyURL(rawProxyURL)
	if err != nil {
		return "", err
	}
	normalizedKey, err := ValidateIPv6StickyKey(stickyKey)
	if err != nil {
		return "", err
	}
	parsed, err := url.Parse(normalizedURL)
	if err != nil {
		return "", fmt.Errorf("%w: 代理地址格式无效", ErrInvalidIPv6StickyProxy)
	}
	username := parsed.User.Username()
	password, _ := parsed.User.Password()
	base := ExtractIPv6StickyBaseUsername(username)
	effectiveUser := base + ipv6StickySuffix + "-" + normalizedKey
	if len(effectiveUser) > socks5MaxAuthFieldBytes {
		return "", fmt.Errorf("%w: 拼接粘性标识后的 SOCKS5 用户名超过 255 字节限制", ErrInvalidIPv6StickyProxy)
	}
	parsed.User = url.UserPassword(effectiveUser, password)
	return parsed.String(), nil
}

func isValidIPv6StickyKey(key string) bool {
	if len(key) == 0 || len(key) > ipv6StickyMaxKeyLength {
		return false
	}
	for index := 0; index < len(key); index++ {
		ch := key[index]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' {
			continue
		}
		return false
	}
	return true
}
