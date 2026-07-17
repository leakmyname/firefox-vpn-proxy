package vpnclient

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const proxyPassFileName = "proxy_pass.json"

// SavedProxyPass is a cached Guardian FPN proxy-pass JWT.
// After it is obtained (possibly via -api-proxy), later runs can reuse it
// without calling Guardian again until near expiry.
type SavedProxyPass struct {
	RawToken   string    `json:"raw_token"`
	QuotaMax   string    `json:"quota_max,omitempty"`
	QuotaLeft  string    `json:"quota_left,omitempty"`
	QuotaReset string    `json:"quota_reset,omitempty"`
	ObtainedAt time.Time `json:"obtained_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	LastProxy  string    `json:"last_proxy,omitempty"`
	LastCountry string   `json:"last_country,omitempty"`
}

func ProxyPassFilePath() string {
	home, err := os.Getwd()
	if err != nil {
		return proxyPassFileName
	}
	return filepath.Join(home, proxyPassFileName)
}

func LoadProxyPass() (*SavedProxyPass, error) {
	data, err := os.ReadFile(ProxyPassFilePath())
	if err != nil {
		return nil, err
	}
	var saved SavedProxyPass
	if err := json.Unmarshal(data, &saved); err != nil {
		return nil, err
	}
	return &saved, nil
}

// LoadUsableProxyPass returns a cached pass if it remains valid for at least lead time.
func LoadUsableProxyPass(lead time.Duration) (*ProxyPassInfo, *SavedProxyPass, error) {
	saved, err := LoadProxyPass()
	if err != nil {
		return nil, nil, err
	}
	if saved.RawToken == "" {
		return nil, saved, fmt.Errorf("empty cached proxy pass")
	}
	claims, err := parseJWTClaims(saved.RawToken)
	if err != nil {
		return nil, saved, err
	}
	info := &ProxyPassInfo{
		RawToken:   saved.RawToken,
		Claims:     *claims,
		QuotaMax:   saved.QuotaMax,
		QuotaLeft:  saved.QuotaLeft,
		QuotaReset: saved.QuotaReset,
	}
	exp := info.ExpiresAt()
	if !saved.ExpiresAt.IsZero() && saved.ExpiresAt.Before(exp) {
		// prefer JWT exp
	}
	if time.Now().Add(lead).After(exp) {
		return nil, saved, fmt.Errorf("cached proxy pass expired or near expiry (%s)", exp.UTC().Format(time.RFC3339))
	}
	return info, saved, nil
}

func SaveProxyPass(info *ProxyPassInfo, lastProxy, lastCountry string) error {
	if info == nil || info.RawToken == "" {
		return fmt.Errorf("nil proxy pass")
	}
	saved := SavedProxyPass{
		RawToken:    info.RawToken,
		QuotaMax:    info.QuotaMax,
		QuotaLeft:   info.QuotaLeft,
		QuotaReset:  info.QuotaReset,
		ObtainedAt:  time.Now().UTC(),
		ExpiresAt:   info.ExpiresAt().UTC(),
		LastProxy:   lastProxy,
		LastCountry: lastCountry,
	}
	data, err := json.MarshalIndent(saved, "", "  ")
	if err != nil {
		return err
	}
	path := ProxyPassFilePath()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("saving proxy pass to %s: %w", path, err)
	}
	return nil
}

func DeleteProxyPass() {
	_ = os.Remove(ProxyPassFilePath())
}
