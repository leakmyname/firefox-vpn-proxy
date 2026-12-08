package main

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"firefox-vpn-proxy/vpnclient"

	"golang.org/x/net/http2"
	"golang.org/x/term"
)

const (
	socksVersion5       = 0x05
	socksCmdConnect     = 0x01
	socksAtypIPv4       = 0x01
	socksAtypDomain     = 0x03
	socksAtypIPv6       = 0x04
	socksAuthNoAuth     = 0x00
	socksAuthNoAccept   = 0xff
	socksReplySuccess   = 0x00
	socksReplyFailure   = 0x01
	socksReplyNotAllow  = 0x02
	socksReplyNetUnrch  = 0x03
	socksReplyHostUnrch = 0x04
	socksReplyCmdUnsup  = 0x07
	socksReplyAtypUnsup = 0x08
)

const (
	proxyPassRenewLead  = 2 * time.Minute
	proxyPassRetryDelay = 30 * time.Second
	oauthRefreshLead    = 2 * time.Minute
)

var (
	version = "dev"
	commit  = "none"

	errProxyHTTP2Unavailable = errors.New("proxy did not negotiate HTTP/2")
	errNoUsableProxySession  = errors.New("no usable upstream proxy session")
	errUnsupportedAddrType   = errors.New("unsupported SOCKS address type")
)

func main() {
	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintf(out, "Firefox VPN local SOCKS5 proxy (%s, commit %s)\n", version, commit)
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Usage:")
		fmt.Fprintln(out, "  firefox-vpn-proxy [flags]")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Authenticates with a Firefox Account (browser PKCE by default),")
		fmt.Fprintln(out, "fetches a Guardian proxy-pass JWT, and exposes a local SOCKS5")
		fmt.Fprintln(out, "CONNECT proxy over a single upstream HTTP/2 connection.")
		fmt.Fprintln(out)
		flag.PrintDefaults()
	}

	guardianFlag := flag.String("guardian", vpnclient.GuardianEndpointDefault, "Guardian API endpoint")
	apiProxyFlag := flag.String("api-proxy", "", "Outbound proxy for Guardian/FxA API calls (http://host:port or socks5://host:port). Use when local IP is geo-blocked (HTTP 451 unavailable_in_region)")
	listenFlag := flag.String("listen", "127.0.0.1:1080", "Local SOCKS5 listen address")
	subscriptionFlag := flag.String("subscription", "", "Serve a dynamic Mihomo proxy-provider YAML on this HTTP address instead of starting SOCKS5")
	loginFlag := flag.Bool("login", false, "Force fresh browser login (ignore saved session)")
	passwordLoginFlag := flag.Bool("password-login", false, "Use email/password login instead of browser auth")
	sessionTokenFlag := flag.String("session-token", "", "Use an existing Guardian session/OAuth token directly")
	printInfoFlag := flag.Bool("print-info", false, "Print user info, quota info, and server list, then exit")
	proxyFlag := flag.String("proxy", "", "Upstream proxy URL or host:port; overrides country/fastest selection")
	countryFlag := flag.String("country", "", "Prefer country code/name (e.g. us, de, sg, Japan). Empty = all")
	fastestFlag := flag.Bool("fastest", false, "Probe TCP latency and pick the fastest upstream (optionally limited by -country)")
	listCountriesFlag := flag.Bool("list-countries", false, "List available countries from server list, then exit")
	forcePassFlag := flag.Bool("force-pass", false, "Ignore cached proxy_pass.json and fetch a fresh proxy-pass")
	passLeadFlag := flag.Duration("pass-lead", 2*time.Minute, "Reuse cached proxy-pass only if it remains valid at least this long")
	timeoutFlag := flag.Duration("timeout", 20*time.Second, "Upstream dial and handshake timeout")
	forceIPv4 := flag.Bool("4", true, "Force IPv4")
	forceIPv6 := flag.Bool("6", false, "Force IPv6")
	flag.Parse()

	if err := vpnclient.SetAPIProxy(strings.TrimSpace(*apiProxyFlag)); err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid -api-proxy: %v\n", err)
		os.Exit(1)
	}
	if proxy := vpnclient.APIProxy(); proxy != "" {
		fmt.Printf("API egress proxy: %s\n", proxy)
	}

	var proto string
	switch {
	case *forceIPv4 && *forceIPv6:
		fmt.Fprintln(os.Stderr, "Cannot use -4 and -6 together")
		os.Exit(1)
	case *forceIPv4:
		proto = "tcp4"
	case *forceIPv6:
		proto = "tcp6"
	default:
		proto = "tcp"
	}

	needServerList := strings.TrimSpace(*subscriptionFlag) != "" || strings.TrimSpace(*proxyFlag) == "" || *printInfoFlag || *listCountriesFlag || *fastestFlag || strings.TrimSpace(*countryFlag) != ""
	runtimeAuth, tokenSource, countries := prepareInputs(
		*loginFlag,
		*passwordLoginFlag,
		strings.TrimSpace(*sessionTokenFlag),
		needServerList,
		*guardianFlag,
	)

	if *listCountriesFlag {
		if len(countries) == 0 {
			var err error
			countries, err = vpnclient.FetchServerList()
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error fetching server list: %v\n", err)
				os.Exit(1)
			}
		}
		fmt.Println("Code\tCountry\tServers")
		for _, line := range vpnclient.CountrySummary(countries) {
			fmt.Println(line)
		}
		return
	}
	if strings.TrimSpace(*subscriptionFlag) != "" {
		if err := runSubscriptionServer(strings.TrimSpace(*subscriptionFlag), *guardianFlag, runtimeAuth); err != nil {
			fmt.Fprintf(os.Stderr, "Error: subscription server: %v\n", err)
			os.Exit(1)
		}
		return
	}

	selectedProxy, selectedCountry, err := resolveProxyAdvanced(
		strings.TrimSpace(*proxyFlag),
		strings.TrimSpace(*countryFlag),
		*fastestFlag,
		countries,
		*timeoutFlag,
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error selecting proxy: %v\n", err)
		os.Exit(1)
	}

	proxyURL, err := normalizeProxyURL(selectedProxy)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid proxy: %v\n", err)
		os.Exit(1)
	}

	pass, passSource, err := loadOrFetchProxyPass(
		*guardianFlag,
		runtimeAuth.Token.AccessToken,
		!*forcePassFlag,
		*passLeadFlag,
		selectedProxy,
		selectedCountry,
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error fetching proxy pass: %v\n", err)
		if strings.Contains(err.Error(), "unavailable_in_region") {
			fmt.Fprintln(os.Stderr, "Hint: local IP is geo-blocked for minting proxy-pass. Use -api-proxy once to fetch/save pass; later runs can reuse proxy_pass.json without API proxy.")
		}
		os.Exit(1)
	}
	if *printInfoFlag {
		printRuntimeInfo(*guardianFlag, runtimeAuth.Token.AccessToken, pass, countries)
		fmt.Printf("Proxy pass source: %s\n", passSource)
		return
	}

	controller, err := newProxyController(proxyControllerConfig{
		Guardian: *guardianFlag,
		ProxyURL: proxyURL,
		Proto:    proto,
		Timeout:  *timeoutFlag,
		Auth:     runtimeAuth,
		Pass:     pass,
	})
	if err != nil {
		if errors.Is(err, errProxyHTTP2Unavailable) {
			fmt.Fprintln(os.Stderr, "Error: upstream proxy does not support HTTP/2; refusing to start because this server must use a single upstream TCP connection.")
		} else {
			fmt.Fprintf(os.Stderr, "Error: could not establish upstream HTTP/2 proxy session: %v\n", err)
		}
		os.Exit(1)
	}
	defer controller.Close()
	go controller.runRenewalLoop()

	ln, err := net.Listen("tcp", *listenFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error listening on %s: %v\n", *listenFlag, err)
		os.Exit(1)
	}
	defer ln.Close()

	fmt.Printf("SOCKS5 listen:  %s\n", ln.Addr().String())
	fmt.Printf("Upstream proxy: %s\n", selectedProxy)
	fmt.Printf("Auth source:    %s\n", tokenSource)
	fmt.Printf("Pass source:    %s\n", passSource)
	fmt.Printf("Proxy pass exp: %s\n", pass.ExpiresAt().UTC().Format(time.RFC3339))
	if selectedCountry != "" {
		fmt.Printf("Country:        %s\n", selectedCountry)
	}
	fmt.Printf("Transport:      single upstream HTTP/2 %s connection\n", strings.ToUpper(proto))

	server := &socksServer{upstream: controller}
	for {
		conn, err := ln.Accept()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Accept error: %v\n", err)
			continue
		}
		go server.handleConn(conn)
	}
}

func prepareInputs(forceLogin, passwordLogin bool, sessionToken string, needServerList bool, guardian string) (*runtimeAuth, string, []vpnclient.Country) {
	var token *vpnclient.TokenResponse
	var tokenSource string
	var obtainedAt time.Time

	switch {
	case sessionToken != "":
		now := time.Now()
		fmt.Println("Using provided session token")
		token = &vpnclient.TokenResponse{
			AccessToken: sessionToken,
			TokenType:   "bearer",
		}
		token.ObtainedAt = now
		obtainedAt = now
		tokenSource = "session-token flag"
	default:
		token, tokenSource, obtainedAt = obtainSession(forceLogin, passwordLogin, guardian)
	}

	if err := vpnclient.SaveTokens(token); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not save tokens: %v\n", err)
	}

	var countries []vpnclient.Country
	if needServerList {
		var err error
		countries, err = vpnclient.FetchServerList()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: could not fetch server list: %v\n", err)
		}
	}

	return &runtimeAuth{
		Token:      token,
		ObtainedAt: obtainedAt,
	}, tokenSource, countries
}

func obtainSession(forceLogin, passwordLogin bool, guardian string) (*vpnclient.TokenResponse, string, time.Time) {
	if !forceLogin {
		saved, err := vpnclient.LoadTokens()
		if err == nil && saved.AccessToken != "" {
			if saved.RefreshToken != "" {
				fmt.Print("Refreshing OAuth token... ")
				token, err := vpnclient.FxaRefreshToken(saved.RefreshToken, saved.ClientID)
				if err != nil {
					fmt.Printf("failed: %v\n", err)
					fmt.Fprintln(os.Stderr, "Falling back to saved access token / re-login.")
				} else {
					fmt.Println("OK")
					token.ObtainedAt = time.Now()
					return token, "refresh token", token.ObtainedAt
				}
			}
			fmt.Println("Using saved session token")
			return &vpnclient.TokenResponse{
				AccessToken:  saved.AccessToken,
				RefreshToken: saved.RefreshToken,
				ClientID:     saved.ClientID,
				ExpiresIn:    saved.ExpiresIn,
				Scope:        saved.Scope,
				TokenType:    saved.TokenType,
				ObtainedAt:   saved.ObtainedAt,
			}, "saved session", saved.ObtainedAt
		}
	}

	if passwordLogin {
		email, password := promptCredentials()
		fmt.Print("Logging in with password... ")
		loginResp, err := vpnclient.FxaLogin(email, password)
		if err != nil {
			fmt.Printf("failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("OK")

		fmt.Print("Getting OAuth token... ")
		token, err := vpnclient.FxaOAuthToken(loginResp.SessionToken)
		if err != nil {
			fmt.Printf("failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("OK")
		token.ObtainedAt = time.Now()
		return token, "password login", token.ObtainedAt
	}

	fmt.Println("Starting browser authorization...")
	result, err := vpnclient.BrowserLogin(guardian)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Browser authorization failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Browser authorization OK")
	if result.Token == nil || result.Token.AccessToken == "" {
		fmt.Fprintln(os.Stderr, "Browser authorization returned empty token")
		os.Exit(1)
	}
	result.Token.ObtainedAt = time.Now()
	return result.Token, "browser login", result.Token.ObtainedAt
}

func promptCredentials() (string, string) {
	reader := bufio.NewReader(os.Stdin)
	fmt.Println("=== Firefox VPN Proxy ===")
	fmt.Println()
	fmt.Print("Firefox Account email: ")
	email, _ := reader.ReadString('\n')

	fmt.Print("Password: ")
	passwordBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading password: %v\n", err)
		os.Exit(1)
	}
	return strings.TrimSpace(email), string(passwordBytes)
}

func BytesToGB(bytes string) float64 {
	fbytes, err := strconv.ParseInt(bytes, 10, 64)
	if err == nil {
		return float64(fbytes) / (1024 * 1024 * 1024)
	}
	return 0
}

func printRuntimeInfo(guardian, accessToken string, pass *vpnclient.ProxyPassInfo, countries []vpnclient.Country) {
	fmt.Println("=== User Info ===")
	ent, err := vpnclient.FetchUserInfo(guardian, accessToken)
	if err != nil {
		fmt.Printf("Warning: could not fetch user info: %v\n", err)
	} else {
		fmt.Printf("Subscribed:    %v\n", ent.Subscribed)
		fmt.Printf("UID:           %d\n", ent.UID)
		fmt.Printf("Max Limit:     %.2f Gb\n", BytesToGB(ent.MaxBytes))
	}

	fmt.Println()
	fmt.Println("=== Proxy Pass ===")
	tok := pass.RawToken
	if len(tok) > 40 {
		fmt.Printf("JWT Token:     %s...%s\n", tok[:20], tok[len(tok)-20:])
	} else {
		fmt.Printf("JWT Token:     %s\n", tok)
	}
	fmt.Printf("Subject:       %s\n", pass.Claims.Sub)
	fmt.Printf("Issuer:        %s\n", pass.Claims.Iss)
	fmt.Printf("Audience:      %s\n", pass.Claims.Aud)
	fmt.Printf("Not Before:    %s\n", pass.NotBefore().UTC().Format("2006-01-02 15:04:05 UTC"))
	fmt.Printf("Expires At:    %s\n", pass.ExpiresAt().UTC().Format("2006-01-02 15:04:05 UTC"))

	if pass.QuotaMax != "" {
		fmt.Println()
		fmt.Println("=== Usage Quota ===")
		fmt.Printf("Limit:         %.2f Gb\n", BytesToGB(pass.QuotaMax))
		fmt.Printf("Remaining:     %.2f Gb\n", BytesToGB(pass.QuotaLeft))
		fmt.Printf("Resets At:     %s\n", pass.QuotaReset)
	}

	fmt.Println()
	fmt.Println("=== Server List ===")
	if len(countries) == 0 {
		fmt.Println("No servers found in Remote Settings.")
		return
	}
	vpnclient.PrintServerList(countries)
}

func loadOrFetchProxyPass(guardian, accessToken string, useCache bool, lead time.Duration, selectedProxy, selectedCountry string) (*vpnclient.ProxyPassInfo, string, error) {
	if useCache {
		if pass, saved, err := vpnclient.LoadUsableProxyPass(lead); err == nil {
			_ = vpnclient.SaveProxyPass(pass, firstNonEmpty(selectedProxy, saved.LastProxy), firstNonEmpty(selectedCountry, saved.LastCountry))
			return pass, "cache " + vpnclient.ProxyPassFilePath(), nil
		}
	}
	pass, err := fetchFreshProxyPass(guardian, accessToken)
	if err != nil {
		return nil, "", err
	}
	if err := vpnclient.SaveProxyPass(pass, selectedProxy, selectedCountry); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not save proxy pass: %v\n", err)
	} else {
		fmt.Printf("Saved proxy pass to %s (reusable without API proxy until %s)\n", vpnclient.ProxyPassFilePath(), pass.ExpiresAt().UTC().Format(time.RFC3339))
	}
	return pass, "guardian fetch", nil
}

func fetchFreshProxyPass(guardian, accessToken string) (*vpnclient.ProxyPassInfo, error) {
	pass, err := vpnclient.FetchProxyPass(guardian, accessToken)
	if errors.Is(err, vpnclient.ErrNotEntitled) {
		fmt.Println("Account is not activated with Guardian; activating...")
		if _, activateErr := vpnclient.ActivateAccount(guardian, accessToken); activateErr != nil {
			return nil, activateErr
		}
		fmt.Println("Account activated; retrying proxy pass...")
		pass, err = vpnclient.FetchProxyPass(guardian, accessToken)
	}
	if err != nil {
		return nil, err
	}
	return pass, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func resolveProxyAdvanced(proxyFlag, countryFlag string, fastest bool, countries []vpnclient.Country, timeout time.Duration) (string, string, error) {
	if proxyFlag != "" {
		return proxyFlag, countryFlag, nil
	}
	filtered := vpnclient.FilterCountries(countries, countryFlag)
	if countryFlag != "" && len(filtered) == 0 {
		return "", "", fmt.Errorf("no servers matched -country %q (try -list-countries)", countryFlag)
	}
	endpoints := vpnclient.ListEndpoints(filtered)
	if len(endpoints) == 0 {
		return "", "", fmt.Errorf("no CONNECT proxies available from server list; pass -proxy explicitly")
	}
	if !fastest {
		host := endpoints[rand.IntN(len(endpoints))]
		return host.HostPort, labelCountry(host), nil
	}
	fmt.Printf("Probing %d endpoints for lowest TCP latency...\n", len(endpoints))
	probeTimeout := timeout
	if probeTimeout <= 0 || probeTimeout > 2*time.Second {
		probeTimeout = 2 * time.Second
	}
	probed := vpnclient.ProbeLatency(endpoints, probeTimeout, 25)
	best, err := vpnclient.PickFastest(probed)
	if err != nil {
		return "", "", err
	}
	fmt.Printf("Fastest: %s (%s, %s)\n", best.HostPort, labelCountry(best), best.Latency)
	return best.HostPort, labelCountry(best), nil
}

func labelCountry(e vpnclient.ProxyEndpoint) string {
	if e.CountryCode != "" && e.Country != "" {
		return strings.ToUpper(e.CountryCode) + " / " + e.Country
	}
	if e.Country != "" {
		return e.Country
	}
	return strings.ToUpper(e.CountryCode)
}

func resolveProxy(proxyFlag string, countries []vpnclient.Country) (string, error) {
	if proxyFlag != "" {
		return proxyFlag, nil
	}
	proxies := vpnclient.ConnectProxyHosts(countries)
	if len(proxies) == 0 {
		return "", fmt.Errorf("no CONNECT proxies available from server list; pass -proxy explicitly")
	}
	return proxies[rand.IntN(len(proxies))], nil
}

func normalizeProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("empty proxy value")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("missing proxy host")
	}
	return u, nil
}

type tunnelOpener interface {
	OpenTunnel(authority string) (net.Conn, error)
}

type proxySession interface {
	OpenTunnel(authority string) (net.Conn, error)
	Close() error
}

type runtimeAuth struct {
	Token      *vpnclient.TokenResponse
	ObtainedAt time.Time
}

func (a *runtimeAuth) accessTokenValid(now time.Time) bool {
	if a == nil || a.Token == nil || a.Token.AccessToken == "" {
		return false
	}
	if a.Token.ExpiresIn <= 0 {
		return true
	}
	expiry := a.ObtainedAt.Add(time.Duration(a.Token.ExpiresIn) * time.Second)
	return now.Before(expiry.Add(-oauthRefreshLead))
}

type socksServer struct {
	upstream tunnelOpener
}

func (s *socksServer) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	target, rep, err := handshakeSOCKS5(conn)
	if err != nil {
		return
	}
	if rep != socksReplySuccess {
		_ = writeSOCKSReply(conn, rep, nil)
		return
	}

	upstream, err := s.upstream.OpenTunnel(target)
	if err != nil {
		_ = writeSOCKSReply(conn, mapUpstreamError(err), nil)
		return
	}
	defer upstream.Close()

	_ = conn.SetDeadline(time.Time{})
	if err := writeSOCKSReply(conn, socksReplySuccess, nil); err != nil {
		return
	}
	proxyBidirectional(conn, upstream)
}

func handshakeSOCKS5(conn net.Conn) (string, byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return "", socksReplyFailure, err
	}
	if header[0] != socksVersion5 {
		return "", socksReplyFailure, fmt.Errorf("unsupported SOCKS version %d", header[0])
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", socksReplyFailure, err
	}
	method := byte(socksAuthNoAccept)
	for _, candidate := range methods {
		if candidate == socksAuthNoAuth {
			method = socksAuthNoAuth
			break
		}
	}
	if _, err := conn.Write([]byte{socksVersion5, method}); err != nil {
		return "", socksReplyFailure, err
	}
	if method == socksAuthNoAccept {
		return "", socksReplyNotAllow, fmt.Errorf("no acceptable auth method")
	}

	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return "", socksReplyFailure, err
	}
	if req[0] != socksVersion5 {
		return "", socksReplyFailure, fmt.Errorf("bad request version")
	}
	if req[1] != socksCmdConnect {
		return "", socksReplyCmdUnsup, fmt.Errorf("unsupported command %d", req[1])
	}

	host, err := readSOCKSAddr(conn, req[3])
	if err != nil {
		if errors.Is(err, errUnsupportedAddrType) {
			return "", socksReplyAtypUnsup, err
		}
		return "", socksReplyFailure, err
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(conn, portBytes[:]); err != nil {
		return "", socksReplyFailure, err
	}
	port := binary.BigEndian.Uint16(portBytes[:])
	return net.JoinHostPort(host, fmt.Sprintf("%d", port)), socksReplySuccess, nil
}

func readSOCKSAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case socksAtypIPv4:
		buf := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return net.IP(buf).String(), nil
	case socksAtypIPv6:
		buf := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return net.IP(buf).String(), nil
	case socksAtypDomain:
		var size [1]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return "", err
		}
		buf := make([]byte, int(size[0]))
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return string(buf), nil
	default:
		return "", errUnsupportedAddrType
	}
}

func writeSOCKSReply(w io.Writer, rep byte, addr net.Addr) error {
	host := "0.0.0.0"
	port := 0
	if addr != nil {
		if tcpAddr, ok := addr.(*net.TCPAddr); ok {
			host = tcpAddr.IP.String()
			port = tcpAddr.Port
		}
	}

	ip := net.ParseIP(host)
	atyp := byte(socksAtypIPv4)
	addrBytes := []byte{0, 0, 0, 0}
	if ip != nil && ip.To4() != nil {
		addrBytes = ip.To4()
	} else if ip != nil && ip.To16() != nil {
		atyp = socksAtypIPv6
		addrBytes = ip.To16()
	}

	reply := make([]byte, 0, 6+len(addrBytes))
	reply = append(reply, socksVersion5, rep, 0x00, atyp)
	reply = append(reply, addrBytes...)
	reply = append(reply, byte(port>>8), byte(port))
	_, err := w.Write(reply)
	return err
}

func mapUpstreamError(err error) byte {
	if errors.Is(err, errNoUsableProxySession) {
		return socksReplyHostUnrch
	}
	if errors.Is(err, errUnsupportedAddrType) {
		return socksReplyAtypUnsup
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return socksReplyHostUnrch
	}
	return socksReplyFailure
}

func proxyBidirectional(clientConn, upstreamConn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstreamConn, clientConn)
		if closeWriter, ok := upstreamConn.(interface{ CloseWrite() error }); ok {
			_ = closeWriter.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upstreamConn)
		if closeWriter, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = closeWriter.CloseWrite()
		}
	}()

	wg.Wait()
}

type h2ProxySession struct {
	raw       *tls.Conn
	cc        *http2.ClientConn
	proxyHost string
	token     string
}

func newH2ProxySession(proxyURL *url.URL, proto string, token string, timeout time.Duration) (*h2ProxySession, error) {
	proxyHost := proxyURL.Host
	if proxyURL.Port() == "" {
		proxyHost = proxyURL.Hostname() + ":443"
	}

	dialer := &net.Dialer{Timeout: timeout}
	proxyTLS, err := tls.DialWithDialer(dialer, proto, proxyHost, &tls.Config{
		ServerName: proxyURL.Hostname(),
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2"},
	})
	if err != nil {
		return nil, err
	}

	if proxyTLS.ConnectionState().NegotiatedProtocol != "h2" {
		_ = proxyTLS.Close()
		return nil, errProxyHTTP2Unavailable
	}

	cc, err := new(http2.Transport).NewClientConn(proxyTLS)
	if err != nil {
		_ = proxyTLS.Close()
		return nil, err
	}

	return &h2ProxySession{
		raw:       proxyTLS,
		cc:        cc,
		proxyHost: proxyHost,
		token:     token,
	}, nil
}

func (s *h2ProxySession) OpenTunnel(authority string) (net.Conn, error) {
	pr, pw := io.Pipe()
	req, err := http.NewRequest(http.MethodConnect, "http://"+authority, pr)
	if err != nil {
		return nil, err
	}
	req.Host = authority
	req.URL.Host = s.proxyHost
	req.Header.Set("Proxy-Authorization", "Bearer "+s.token)

	resp, err := s.cc.RoundTrip(req)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		_ = resp.Body.Close()
		_ = pr.Close()
		_ = pw.Close()
		return nil, fmt.Errorf("proxy CONNECT failed: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}

	return &tunnelConn{
		reader:  resp.Body,
		writer:  pw,
		reqBody: pr,
	}, nil
}

func (s *h2ProxySession) Close() error {
	var err error
	if s.cc != nil {
		err = s.cc.Close()
		s.cc = nil
	}
	if s.raw != nil {
		if closeErr := s.raw.Close(); err == nil {
			err = closeErr
		}
		s.raw = nil
	}
	return err
}

type tunnelConn struct {
	reader    io.ReadCloser
	writer    *io.PipeWriter
	reqBody   *io.PipeReader
	closeOnce sync.Once
	closeErr  error
}

func (c *tunnelConn) Read(p []byte) (int, error)  { return c.reader.Read(p) }
func (c *tunnelConn) Write(p []byte) (int, error) { return c.writer.Write(p) }

func (c *tunnelConn) Close() error {
	c.closeOnce.Do(func() {
		if c.writer != nil {
			_ = c.writer.Close()
		}
		if c.reqBody != nil {
			_ = c.reqBody.Close()
		}
		if c.reader != nil {
			c.closeErr = c.reader.Close()
		}
	})
	return c.closeErr
}

func (c *tunnelConn) LocalAddr() net.Addr              { return tunnelAddr("h2-connect-stream") }
func (c *tunnelConn) RemoteAddr() net.Addr             { return tunnelAddr("h2-connect-stream") }
func (c *tunnelConn) SetDeadline(time.Time) error      { return nil }
func (c *tunnelConn) SetReadDeadline(time.Time) error  { return nil }
func (c *tunnelConn) SetWriteDeadline(time.Time) error { return nil }

type tunnelAddr string

func (a tunnelAddr) Network() string { return "tcp" }
func (a tunnelAddr) String() string  { return string(a) }

type managedSession struct {
	session   proxySession
	expiresAt time.Time
	refs      int
	accepting bool
}

type proxyControllerConfig struct {
	Guardian string
	ProxyURL *url.URL
	Proto    string
	Timeout  time.Duration
	Auth     *runtimeAuth
	Pass     *vpnclient.ProxyPassInfo
}

type proxyController struct {
	guardian       string
	proxyURL       *url.URL
	timeout        time.Duration
	sessionFactory func(token string) (proxySession, error)

	mu      sync.Mutex
	auth    *runtimeAuth
	current *managedSession
	closed  bool
}

func newProxyController(cfg proxyControllerConfig) (*proxyController, error) {
	session, err := newH2ProxySession(cfg.ProxyURL, cfg.Proto, cfg.Pass.RawToken, cfg.Timeout)
	if err != nil {
		return nil, err
	}

	return &proxyController{
		guardian: cfg.Guardian,
		proxyURL: cfg.ProxyURL,
		timeout:  cfg.Timeout,
		sessionFactory: func(token string) (proxySession, error) {
			return newH2ProxySession(cfg.ProxyURL, cfg.Proto, token, cfg.Timeout)
		},
		auth: cfg.Auth,
		current: &managedSession{
			session:   session,
			expiresAt: cfg.Pass.ExpiresAt(),
			accepting: true,
		},
	}, nil
}

func (c *proxyController) OpenTunnel(authority string) (net.Conn, error) {
	ms, release, err := c.acquireSession()
	if err != nil {
		return nil, err
	}
	conn, err := ms.session.OpenTunnel(authority)
	if err != nil {
		release()
		return nil, err
	}
	return &managedTunnelConn{Conn: conn, release: release}, nil
}

func (c *proxyController) acquireSession() (*managedSession, func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil, nil, errNoUsableProxySession
	}
	if c.current == nil || !c.current.accepting {
		return nil, nil, errNoUsableProxySession
	}
	if time.Now().After(c.current.expiresAt) {
		c.current.accepting = false
		c.maybeCloseLocked(c.current)
		return nil, nil, errNoUsableProxySession
	}

	ms := c.current
	ms.refs++
	return ms, func() { c.releaseSession(ms) }, nil
}

func (c *proxyController) releaseSession(ms *managedSession) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ms.refs--
	c.maybeCloseLocked(ms)
}

func (c *proxyController) maybeCloseLocked(ms *managedSession) {
	if ms == nil || ms.accepting || ms.refs > 0 || ms.session == nil {
		return
	}
	_ = ms.session.Close()
	ms.session = nil
}

func (c *proxyController) swapSession(newSession proxySession, expiresAt time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	old := c.current
	c.current = &managedSession{
		session:   newSession,
		expiresAt: expiresAt,
		accepting: true,
	}
	if old != nil {
		old.accepting = false
		c.maybeCloseLocked(old)
	}
}

func (c *proxyController) disableExpiredSession(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.current != nil && c.current.accepting && !now.Before(c.current.expiresAt) {
		c.current.accepting = false
		c.maybeCloseLocked(c.current)
	}
}

func (c *proxyController) currentExpiry() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil {
		return time.Time{}
	}
	return c.current.expiresAt
}

func (c *proxyController) runRenewalLoop() {
	for {
		c.mu.Lock()
		closed := c.closed
		c.mu.Unlock()
		if closed {
			return
		}
		sleep := c.nextRenewalDelay()
		if sleep > 0 {
			time.Sleep(sleep)
		}
		if err := c.renew(); err != nil {
			now := time.Now()
			fmt.Fprintf(os.Stderr, "Proxy pass renewal failed: %v\n", err)
			c.disableExpiredSession(now)
			time.Sleep(proxyPassRetryDelay)
			continue
		}
		fmt.Fprintf(os.Stderr, "Proxy pass renewed; next expiry %s\n", c.currentExpiry().UTC().Format(time.RFC3339))
	}
}

func (c *proxyController) nextRenewalDelay() time.Duration {
	expiry := c.currentExpiry()
	if expiry.IsZero() {
		return proxyPassRetryDelay
	}
	renewAt := expiry.Add(-proxyPassRenewLead)
	delay := time.Until(renewAt)
	if delay < 0 {
		return 0
	}
	return delay
}

func (c *proxyController) renew() error {
	auth, err := c.ensureOAuthToken()
	if err != nil {
		return err
	}

	pass, err := vpnclient.FetchProxyPass(c.guardian, auth.Token.AccessToken)
	if err != nil {
		return err
	}
	if err := vpnclient.SaveProxyPass(pass, c.proxyURL.Host, ""); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not save renewed proxy pass: %v\n", err)
	}

	session, err := c.sessionFactory(pass.RawToken)
	if err != nil {
		return err
	}

	c.swapSession(session, pass.ExpiresAt())
	return nil
}

func (c *proxyController) ensureOAuthToken() (*runtimeAuth, error) {
	c.mu.Lock()
	auth := c.auth
	c.mu.Unlock()

	now := time.Now()
	if auth != nil && auth.accessTokenValid(now) {
		return auth, nil
	}
	if auth == nil || auth.Token == nil {
		return nil, fmt.Errorf("no session available for background renewal")
	}
	if auth.Token.RefreshToken == "" {
		if auth.Token.AccessToken != "" {
			return auth, nil
		}
		return nil, fmt.Errorf("no refresh token available for background renewal")
	}

	token, err := vpnclient.FxaRefreshToken(auth.Token.RefreshToken, auth.Token.ClientID)
	if err != nil {
		return nil, err
	}

	refreshed := &runtimeAuth{
		Token:      token,
		ObtainedAt: token.ObtainedAt,
	}
	if err := vpnclient.SaveTokens(token); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not save refreshed tokens: %v\n", err)
	}

	c.mu.Lock()
	c.auth = refreshed
	c.mu.Unlock()
	return refreshed, nil
}

func (c *proxyController) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.closed = true
	var err error
	if c.current != nil && c.current.session != nil {
		err = c.current.session.Close()
		c.current.session = nil
	}
	return err
}

type managedTunnelConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *managedTunnelConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		if c.release != nil {
			c.release()
		}
	})
	return err
}
