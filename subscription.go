package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"firefox-vpn-proxy/vpnclient"

	"gopkg.in/yaml.v3"
)

type mihomoProxy struct {
	Name    string            `yaml:"name"`
	Type    string            `yaml:"type"`
	Server  string            `yaml:"server"`
	Port    int               `yaml:"port"`
	TLS     bool              `yaml:"tls"`
	Headers map[string]string `yaml:"headers,omitempty"`
}

type mihomoProxyProvider struct {
	Proxies []mihomoProxy `yaml:"proxies"`
}

type subscriptionServer struct {
	guardian string
	auth     *runtimeAuth
	mu       sync.Mutex

	fetchPassFunc    func(string, string) (*vpnclient.ProxyPassInfo, error)
	refreshTokenFunc func(string, string) (*vpnclient.TokenResponse, error)
	serverListFunc   func() ([]vpnclient.Country, error)
}

const subscriptionTokenRefreshInterval = time.Minute

func runSubscriptionServer(listenAddr, guardian string, auth *runtimeAuth) error {
	server := &subscriptionServer{
		guardian: guardian,
		auth:     auth,
	}
	go server.runTokenRefreshLoop()

	mux := http.NewServeMux()
	mux.Handle("/proxies.yaml", server)
	mux.Handle("/", server)

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("subscription listen: %w", err)
	}
	defer ln.Close()

	fmt.Printf("Subscription URL: http://%s/proxies.yaml\n", ln.Addr().String())
	httpServer := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (s *subscriptionServer) runTokenRefreshLoop() {
	ticker := time.NewTicker(subscriptionTokenRefreshInterval)
	defer ticker.Stop()

	for range ticker.C {
		s.mu.Lock()
		_, err := s.currentAccessToken()
		s.mu.Unlock()
		if err != nil {
			fmt.Fprintf(os.Stderr, "OAuth token background refresh failed: %v\n", err)
		}
	}
}

func (s *subscriptionServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	accessToken, err := s.currentAccessToken()
	if err != nil {
		http.Error(w, "could not refresh Firefox account token: "+err.Error(), http.StatusBadGateway)
		return
	}
	fetchPass := s.fetchPassFunc
	if fetchPass == nil {
		fetchPass = fetchFreshProxyPass
	}
	pass, err := fetchPass(s.guardian, accessToken)
	if errors.Is(err, vpnclient.ErrUnauthorized) {
		fmt.Fprintln(os.Stderr, "Guardian rejected the access token; forcing OAuth refresh and retrying")
		accessToken, err = s.refreshAccessToken()
		if err == nil {
			pass, err = fetchPass(s.guardian, accessToken)
		}
	}
	if err != nil {
		http.Error(w, "could not refresh proxy pass: "+err.Error(), http.StatusBadGateway)
		return
	}
	fetchServerList := s.serverListFunc
	if fetchServerList == nil {
		fetchServerList = vpnclient.FetchServerList
	}
	countries, err := fetchServerList()
	if err != nil {
		http.Error(w, "could not refresh server list: "+err.Error(), http.StatusBadGateway)
		return
	}
	provider, err := buildMihomoProxyProvider(countries, pass.RawToken)
	if err != nil {
		http.Error(w, "could not build proxy subscription: "+err.Error(), http.StatusBadGateway)
		return
	}
	data, err := yaml.Marshal(provider)
	if err != nil {
		http.Error(w, "could not encode proxy subscription: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if err := vpnclient.SaveProxyPass(pass, "", ""); err != nil {
		fmt.Printf("Warning: could not save subscription proxy pass: %v\n", err)
	}

	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Profile-Update-Interval", "300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

func (s *subscriptionServer) currentAccessToken() (string, error) {
	if s.auth == nil || s.auth.Token == nil || s.auth.Token.AccessToken == "" {
		return "", errors.New("no Firefox account session available")
	}
	if s.auth.accessTokenValid(time.Now()) {
		return s.auth.Token.AccessToken, nil
	}
	return s.refreshAccessToken()
}

func (s *subscriptionServer) refreshAccessToken() (string, error) {
	if s.auth.Token.RefreshToken == "" {
		return "", errors.New("access token expired and no refresh token is available")
	}

	refreshToken := s.refreshTokenFunc
	if refreshToken == nil {
		refreshToken = func(refreshToken, clientID string) (*vpnclient.TokenResponse, error) {
			return vpnclient.FxaRefreshToken(refreshToken, clientID)
		}
	}
	token, err := refreshToken(s.auth.Token.RefreshToken, s.auth.Token.ClientID)
	if err != nil {
		return "", err
	}
	s.auth = &runtimeAuth{
		Token:      token,
		ObtainedAt: token.ObtainedAt,
	}
	if err := vpnclient.SaveTokens(token); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not save refreshed token: %v\n", err)
	}
	return token.AccessToken, nil
}

func buildMihomoProxyProvider(countries []vpnclient.Country, rawToken string) (*mihomoProxyProvider, error) {
	endpoints := vpnclient.ListAvailableEndpoints(countries)
	if len(endpoints) == 0 {
		return nil, errors.New("no available CONNECT proxy endpoints")
	}

	codeCounts := make(map[string]int)
	for _, endpoint := range endpoints {
		codeCounts[proxyNameCode(endpoint.CountryCode)]++
	}
	codeIndexes := make(map[string]int)
	proxies := make([]mihomoProxy, 0, len(endpoints))
	for _, endpoint := range endpoints {
		host, port, err := net.SplitHostPort(endpoint.HostPort)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy endpoint %q: %w", endpoint.HostPort, err)
		}
		portNumber, err := strconv.Atoi(port)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy endpoint %q: %w", endpoint.HostPort, err)
		}
		code := proxyNameCode(endpoint.CountryCode)
		codeIndexes[code]++
		name := "firefox-vpn-" + code
		if codeCounts[code] > 1 {
			name += fmt.Sprintf("-%d", codeIndexes[code])
		}
		proxies = append(proxies, mihomoProxy{
			Name:    name,
			Type:    "http",
			Server:  host,
			Port:    portNumber,
			TLS:     true,
			Headers: map[string]string{"Proxy-Authorization": "Bearer " + rawToken},
		})
	}
	return &mihomoProxyProvider{Proxies: proxies}, nil
}

func proxyNameCode(code string) string {
	code = strings.ToLower(strings.TrimSpace(code))
	var out strings.Builder
	for _, r := range code {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			out.WriteRune(r)
		}
	}
	if out.Len() == 0 {
		return "proxy"
	}
	return out.String()
}
