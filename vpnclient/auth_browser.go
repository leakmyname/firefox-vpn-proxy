package vpnclient

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

const (
	// Public OAuth client with https redirect accepted by IsFxaRedirectUri.
	// Firefox for Android client; success page shows the auth code.
	fxaOAuthClientID    = "a2270f727f45f648"
	fxaOAuthScope       = "profile https://identity.mozilla.com/apps/vpn"
	fxaOAuthRedirectURI = "https://accounts.firefox.com/oauth/success/a2270f727f45f648"
	fxaAuthorizationURL = "https://oauth.accounts.firefox.com/v1/authorization"
	fxaTokenURL         = "https://oauth.accounts.firefox.com/v1/token"
	browserAuthTimeout  = 10 * time.Minute
	defaultUserAgent    = "Mozilla/5.0 Firefox/149.0"
)

type BrowserAuthResult struct {
	Token *TokenResponse
}

// BrowserLogin performs free FPN OAuth with PKCE (required for public clients, errno 169).
func BrowserLogin(guardianEndpoint string) (*BrowserAuthResult, error) {
	_ = guardianEndpoint

	state, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	verifier, challenge, err := generatePKCE()
	if err != nil {
		return nil, fmt.Errorf("generate PKCE: %w", err)
	}

	codeCh := make(chan string, 1)
	errCh := make(chan error, 1)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen for OAuth helper page: %w", err)
	}
	helperURL := fmt.Sprintf("http://127.0.0.1:%d/", ln.Addr().(*net.TCPAddr).Port)

	mux := http.NewServeMux()
	srv := &http.Server{Handler: mux}
	submit := func(raw string) {
		code := normalizeAuthCode(raw)
		if code == "" {
			return
		}
		select {
		case codeCh <- code:
		default:
		}
	}

	mux.HandleFunc("/", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			code := r.FormValue("code")
			if normalizeAuthCode(code) == "" {
				http.Error(rw, "missing code", http.StatusBadRequest)
				return
			}
			rw.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(rw, successHTML)
			submit(code)
			return
		}
		if q := r.URL.Query().Get("code"); q != "" {
			rw.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(rw, successHTML)
			submit(q)
			return
		}
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(rw, helperHTML)
	})

	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			select {
			case errCh <- err:
			default:
			}
		}
	}()
	defer func() { _ = srv.Close() }()

	authURL, err := buildFxAOAuthURL(state, challenge)
	if err != nil {
		return nil, err
	}

	fmt.Println("=== Free Firefox FPN browser login ===")
	fmt.Println("Firefox Account OAuth + PKCE (public client).")
	fmt.Println("Will NOT open paid Mozilla VPN purchase funnel.")
	fmt.Println()
	fmt.Println("Auth URL:")
	fmt.Println(authURL)
	fmt.Println()
	fmt.Println("Steps:")
	fmt.Println("  1. Sign in on the opened Firefox Accounts page")
	fmt.Println("  2. Land on accounts.firefox.com/oauth/success/...")
	fmt.Println("  3. Copy the code or full success URL")
	fmt.Printf("  4. Paste into %s or this terminal\n", helperURL)
	fmt.Println()

	if err := openBrowser(authURL); err != nil {
		fmt.Printf("Warning: could not open browser automatically: %v\n", err)
	}
	_ = openBrowser(helperURL)

	go func() {
		reader := bufio.NewReader(os.Stdin)
		fmt.Print("Authorization code: ")
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		submit(line)
	}()

	var code string
	select {
	case code = <-codeCh:
	case err := <-errCh:
		return nil, err
	case <-time.After(browserAuthTimeout):
		return nil, fmt.Errorf("timed out waiting for browser authorization (%s)", browserAuthTimeout)
	}

	tok, err := exchangeAuthorizationCode(code, verifier)
	if err != nil {
		return nil, err
	}
	tok.ClientID = fxaOAuthClientID
	return &BrowserAuthResult{Token: tok}, nil
}

func buildFxAOAuthURL(state, codeChallenge string) (string, error) {
	u, err := url.Parse(fxaAuthorizationURL)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("client_id", fxaOAuthClientID)
	q.Set("scope", fxaOAuthScope)
	q.Set("response_type", "code")
	q.Set("access_type", "offline")
	q.Set("redirect_uri", fxaOAuthRedirectURI)
	q.Set("state", state)
	// Public clients require PKCE (errno 169 without these).
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func exchangeAuthorizationCode(code, codeVerifier string) (*TokenResponse, error) {
	form := url.Values{}
	form.Set("client_id", fxaOAuthClientID)
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("code_verifier", codeVerifier)
	form.Set("redirect_uri", fxaOAuthRedirectURI)

	req, err := http.NewRequest(http.MethodPost, fxaTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", defaultUserAgent)

	resp, err := HTTPClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("token exchange request: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		if tok, err2 := exchangeAuthorizationCodeJSON(code, codeVerifier); err2 == nil {
			return tok, nil
		}
		return nil, fmt.Errorf("token exchange failed (HTTP %d): %s", resp.StatusCode, string(data))
	}

	var tok TokenResponse
	if err := json.Unmarshal(data, &tok); err != nil {
		return nil, fmt.Errorf("parse token response: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, fmt.Errorf("token response missing access_token: %s", string(data))
	}
	return &tok, nil
}

func exchangeAuthorizationCodeJSON(code, codeVerifier string) (*TokenResponse, error) {
	body := map[string]string{
		"client_id":     fxaOAuthClientID,
		"grant_type":    "authorization_code",
		"code":          code,
		"code_verifier": codeVerifier,
		"redirect_uri":  fxaOAuthRedirectURI,
	}
	raw, _ := json.Marshal(body)
	for _, tokenURL := range []string{
		"https://oauth.accounts.firefox.com/v1/token",
		"https://api.accounts.firefox.com/v1/oauth/token",
	} {
		req, err := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(string(raw)))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", defaultUserAgent)
		resp, err := HTTPClient().Do(req)
		if err != nil {
			continue
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		var tok TokenResponse
		if err := json.Unmarshal(data, &tok); err != nil {
			continue
		}
		if tok.AccessToken != "" {
			return &tok, nil
		}
	}
	return nil, fmt.Errorf("authorization code exchange failed")
}

func normalizeAuthCode(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, "\"'")
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "code=") {
		if u, err := url.Parse(raw); err == nil {
			if c := u.Query().Get("code"); c != "" {
				return strings.TrimSpace(c)
			}
		}
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == '&' || r == '?' || r == '#'
		}) {
			if strings.HasPrefix(part, "code=") {
				return strings.TrimSpace(strings.TrimPrefix(part, "code="))
			}
		}
	}
	return raw
}

func generatePKCE() (verifier, challenge string, err error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
	buf := make([]byte, 64)
	if _, err = rand.Read(buf); err != nil {
		return "", "", err
	}
	for i := range buf {
		buf[i] = alphabet[int(buf[i])%len(alphabet)]
	}
	verifier = string(buf)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func openBrowser(rawURL string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL).Start()
	case "darwin":
		return exec.Command("open", rawURL).Start()
	default:
		return exec.Command("xdg-open", rawURL).Start()
	}
}

const helperHTML = `<!doctype html><html><body style="font-family:system-ui;max-width:720px;margin:40px auto;padding:0 16px;line-height:1.5">
<h1>Free Firefox FPN Auth</h1>
<p>After Firefox Accounts sign-in, paste the authorization <b>code</b> or the full <b>success URL</b> (contains code=).</p>
<form method="POST" action="/"><textarea name="code" style="width:100%;height:120px" required placeholder="code or https://accounts.firefox.com/oauth/success/...?code=..."></textarea><br/><br/><button type="submit">Submit</button></form>
<p style="color:#666;font-size:14px">If browser login keeps failing, use: firefox-vpn-proxy.exe -password-login</p>
</body></html>`

const successHTML = `<!doctype html><html><body style="font-family:system-ui;margin:40px auto;max-width:640px"><h2>Code received</h2><p>You can close this window.</p></body></html>`
