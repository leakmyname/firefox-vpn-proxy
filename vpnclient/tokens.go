package vpnclient

import (
        "encoding/json"
        "fmt"
        "os"
        "path/filepath"
        "time"
)

const tokenFileName = "tokens.json"

// SavedTokens stores the Guardian session token obtained via browser login.
// For Mozilla VPN Guardian, the login/verify endpoint returns a long-lived
// "token" used as Bearer auth for /api/v1/fpn/* endpoints.
type SavedTokens struct {
        AccessToken  string    `json:"access_token"`
        RefreshToken string    `json:"refresh_token,omitempty"`
        ClientID     string    `json:"client_id,omitempty"`
        Scope        string    `json:"scope,omitempty"`
        TokenType    string    `json:"token_type,omitempty"`
        ExpiresIn    int       `json:"expires_in,omitempty"`
        ObtainedAt   time.Time `json:"obtained_at"`
}

// TokenResponse is a compatibility shape used by the proxy runtime.
type TokenResponse struct {
        AccessToken  string `json:"access_token"`
        RefreshToken string `json:"refresh_token,omitempty"`
        ClientID     string `json:"client_id,omitempty"`
        ExpiresIn    int    `json:"expires_in,omitempty"`
        Scope        string `json:"scope,omitempty"`
        TokenType    string `json:"token_type,omitempty"`
        ObtainedAt   time.Time `json:"-"`
}

func TokenFilePath() string {
        home, err := os.Getwd()
        if err != nil {
                return tokenFileName
        }
        return filepath.Join(home, tokenFileName)
}

func LoadTokens() (*SavedTokens, error) {
        data, err := os.ReadFile(TokenFilePath())
        if err != nil {
                return nil, err
        }
        var tokens SavedTokens
        if err := json.Unmarshal(data, &tokens); err != nil {
                return nil, err
        }
        return &tokens, nil
}

func SaveTokens(tok *TokenResponse) error {
        if tok == nil {
                return fmt.Errorf("nil token")
        }
        obtainedAt := tok.ObtainedAt
        if obtainedAt.IsZero() {
                obtainedAt = time.Now().UTC()
        }
        saved := SavedTokens{
                AccessToken:  tok.AccessToken,
                RefreshToken: tok.RefreshToken,
                ClientID:     tok.ClientID,
                Scope:        tok.Scope,
                TokenType:    tok.TokenType,
                ExpiresIn:    tok.ExpiresIn,
                ObtainedAt:   obtainedAt,
        }
        data, err := json.MarshalIndent(saved, "", "  ")
        if err != nil {
                return err
        }
        path := TokenFilePath()
        if err := os.WriteFile(path, data, 0o600); err != nil {
                return fmt.Errorf("saving tokens to %s: %w", path, err)
        }
        return nil
}

func DeleteTokens() {
        _ = os.Remove(TokenFilePath())
}

// SaveBrowserSession persists a Guardian session token from browser login.
func SaveBrowserSession(sessionToken string) error {
        return SaveTokens(&TokenResponse{
                AccessToken: sessionToken,
                TokenType:   "bearer",
        })
}
