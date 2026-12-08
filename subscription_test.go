package main

import (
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
