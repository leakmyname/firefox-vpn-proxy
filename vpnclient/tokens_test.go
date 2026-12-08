package vpnclient

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSaveTokensPreservesObtainedAt(t *testing.T) {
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

	obtainedAt := time.Now().Add(-25 * time.Hour).UTC().Truncate(time.Second)
	token := &TokenResponse{
		AccessToken: "test-access-token",
		ClientID:    "test-client",
		ExpiresIn:   86399,
		ObtainedAt:  obtainedAt,
	}
	if err := SaveTokens(token); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, tokenFileName)); err != nil {
		t.Fatal(err)
	}

	saved, err := LoadTokens()
	if err != nil {
		t.Fatal(err)
	}
	if !saved.ObtainedAt.Equal(obtainedAt) {
		t.Fatalf("obtained_at changed: got %s, want %s", saved.ObtainedAt, obtainedAt)
	}
}
