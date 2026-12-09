package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"firefox-vpn-proxy/vpnclient"

	"gopkg.in/yaml.v3"
)

func TestBuildMihomoProxyProvider(t *testing.T) {
	countries := []vpnclient.Country{
		{
			Name: "United States",
			Code: "US",
			Cities: []vpnclient.City{{
				Name: "Los Angeles",
				Servers: []vpnclient.Server{
					{Hostname: "us.example.test", Port: 2499},
					{Hostname: "quarantined.example.test", Port: 2499, Quarantined: true},
				},
			}},
		},
		{
			Name:   "Germany",
			Code:   "DE",
			Locked: true,
			Cities: []vpnclient.City{{
				Servers: []vpnclient.Server{{Hostname: "de.example.test", Port: 2499}},
			}},
		},
	}

	provider, err := buildMihomoProxyProvider(countries, "test-token")
	if err != nil {
		t.Fatal(err)
	}
	if len(provider.Proxies) != 1 {
		t.Fatalf("got %d proxies, want 1", len(provider.Proxies))
	}
	proxy := provider.Proxies[0]
	if proxy.Name != "firefox-vpn-us" || proxy.Server != "us.example.test" || proxy.Port != 2499 {
		t.Fatalf("unexpected proxy: %+v", proxy)
	}
	if !proxy.TLS || proxy.Headers["Proxy-Authorization"] != "Bearer test-token" {
		t.Fatalf("unexpected authentication: %+v", proxy)
	}

	data, err := yaml.Marshal(provider)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"proxies:", "type: http", "tls: true", "Proxy-Authorization: Bearer test-token"} {
		if !strings.Contains(text, want) {
			t.Fatalf("output missing %q:\n%s", want, text)
		}
	}
}

func TestBuildMihomoProxyProviderUsesConnectProtocolTarget(t *testing.T) {
	countries := []vpnclient.Country{{
		Name: "Japan",
		Code: "JP",
		Cities: []vpnclient.City{{
			Servers: []vpnclient.Server{{
				Hostname: "fallback.example.test",
				Port:     443,
				Protocols: []vpnclient.Protocol{{
					Name: "connect",
					Host: "connect.example.test",
					Port: 2499,
				}},
			}},
		}},
	}}

	provider, err := buildMihomoProxyProvider(countries, "token")
	if err != nil {
		t.Fatal(err)
	}
	if got := provider.Proxies[0].Server; got != "connect.example.test" {
		t.Fatalf("server = %q", got)
	}
	if got := provider.Proxies[0].Port; got != 2499 {
		t.Fatalf("port = %d", got)
	}
}

func TestAccessTokenValidityUsesOriginalObtainedAt(t *testing.T) {
	now := time.Now()
	auth := &runtimeAuth{
		Token: &vpnclient.TokenResponse{
			AccessToken: "test-access-token",
			ExpiresIn:   86399,
		},
		ObtainedAt: now.Add(-25 * time.Hour),
	}
	if auth.accessTokenValid(now) {
		t.Fatal("token from yesterday is still considered valid")
	}
}

func TestSubscriptionForcesRefreshOnGuardianUnauthorized(t *testing.T) {
	dir := t.TempDir()
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chdir(oldWd); err != nil {
			t.Fatal(err)
		}
	}()

	auth := &runtimeAuth{
		Token: &vpnclient.TokenResponse{
			AccessToken:  "stale-access-token",
			RefreshToken: "valid-refresh-token",
			ClientID:     "test-client",
			ExpiresIn:    3600,
			ObtainedAt:   time.Now(),
		},
		ObtainedAt: time.Now(),
	}
	fetchCalls := 0
	refreshCalls := 0
	server := &subscriptionServer{
		guardian: "https://guardian.example.test",
		auth:     auth,
		fetchPassFunc: func(_, accessToken string) (*vpnclient.ProxyPassInfo, error) {
			fetchCalls++
			if accessToken == "stale-access-token" {
				return nil, vpnclient.ErrUnauthorized
			}
			return &vpnclient.ProxyPassInfo{RawToken: "new-proxy-pass"}, nil
		},
		refreshTokenFunc: func(refreshToken, clientID string) (*vpnclient.TokenResponse, error) {
			refreshCalls++
			if refreshToken != "valid-refresh-token" || clientID != "test-client" {
				t.Fatalf("bad refresh input: %q %q", refreshToken, clientID)
			}
			return &vpnclient.TokenResponse{
				AccessToken:  "fresh-access-token",
				RefreshToken: "valid-refresh-token",
				ClientID:     "test-client",
				ExpiresIn:    3600,
				ObtainedAt:   time.Now(),
			}, nil
		},
		serverListFunc: func() ([]vpnclient.Country, error) {
			return []vpnclient.Country{{
				Name: "United States",
				Code: "US",
				Cities: []vpnclient.City{{
					Name: "Los Angeles",
					Servers: []vpnclient.Server{{
						Hostname: "us.example.test",
						Port:     2499,
					}},
				}},
			}}, nil
		},
	}

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/proxies.yaml", nil)
	server.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body = %q", recorder.Code, recorder.Body.String())
	}
	if fetchCalls != 2 || refreshCalls != 1 {
		t.Fatalf("fetchCalls=%d refreshCalls=%d, want 2 and 1", fetchCalls, refreshCalls)
	}
	if server.auth.Token.AccessToken != "fresh-access-token" {
		t.Fatalf("auth was not refreshed: %q", server.auth.Token.AccessToken)
	}
	if !strings.Contains(recorder.Body.String(), "Bearer new-proxy-pass") {
		t.Fatal("response does not contain the retried proxy pass")
	}
	if _, err := os.Stat(filepath.Join(dir, "tokens.json")); err != nil {
		t.Fatal(err)
	}
}
