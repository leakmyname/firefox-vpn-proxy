package vpnclient

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestGeneratePKCE(t *testing.T) {
	verifier, challenge, err := generatePKCE()
	if err != nil {
		t.Fatal(err)
	}
	if len(verifier) != 64 {
		t.Fatalf("verifier len=%d", len(verifier))
	}
	sum := sha256.Sum256([]byte(verifier))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	if challenge != want {
		t.Fatalf("challenge mismatch")
	}
}

func TestBuildFxAOAuthURLRequiresPKCE(t *testing.T) {
	u, err := buildFxAOAuthURL("state123", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmno")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(u, "/api/v2/vpn/login") {
		t.Fatalf("paid url: %s", u)
	}
	if !strings.Contains(u, "client_id=a2270f727f45f648") {
		t.Fatalf("client: %s", u)
	}
	if !strings.Contains(u, "code_challenge=") || !strings.Contains(u, "code_challenge_method=S256") {
		t.Fatalf("missing PKCE: %s", u)
	}
	if strings.Contains(u, "oauth-redirect-webchannel") {
		t.Fatalf("bad redirect: %s", u)
	}
}

func TestNormalizeAuthCode(t *testing.T) {
	if got := normalizeAuthCode("  abc  "); got != "abc" {
		t.Fatalf("%q", got)
	}
	if got := normalizeAuthCode("https://accounts.firefox.com/oauth/success/a2270f727f45f648?code=zz99&state=1"); got != "zz99" {
		t.Fatalf("%q", got)
	}
}
