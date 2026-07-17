package vpnclient

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var (
	httpMu     sync.RWMutex
	httpClient = &http.Client{Timeout: 30 * time.Second}
	apiProxy   string
)

// SetAPIProxy configures an outbound HTTP(S)/SOCKS proxy used for Guardian and
// Firefox Accounts API requests. Useful when local egress is geo-blocked
// (Guardian HTTP 451 unavailable_in_region).
//
// Examples:
//
//	http://127.0.0.1:7890
//	socks5://127.0.0.1:1080
//	127.0.0.1:7890
func SetAPIProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		httpMu.Lock()
		apiProxy = ""
		httpClient = &http.Client{Timeout: 30 * time.Second}
		httpMu.Unlock()
		return nil
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid api proxy: %w", err)
	}
	if u.Host == "" {
		return fmt.Errorf("invalid api proxy: missing host")
	}

	transport := &http.Transport{
		Proxy: http.ProxyURL(u),
		DialContext: (&net.Dialer{
			Timeout:   20 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	httpMu.Lock()
	apiProxy = u.String()
	httpClient = &http.Client{Timeout: 45 * time.Second, Transport: transport}
	httpMu.Unlock()
	return nil
}

// APIProxy returns the currently configured outbound API proxy, if any.
func APIProxy() string {
	httpMu.RLock()
	defer httpMu.RUnlock()
	return apiProxy
}

// HTTPClient returns the shared API HTTP client.
func HTTPClient() *http.Client {
	httpMu.RLock()
	defer httpMu.RUnlock()
	return httpClient
}
