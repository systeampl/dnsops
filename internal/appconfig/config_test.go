package appconfig

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateOutput(t *testing.T) {
	if err := validate(Config{Output: "json"}); err != nil {
		t.Fatal(err)
	}
	if err := validate(Config{Output: "weird"}); err == nil {
		t.Fatal("expected invalid output error")
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("resolver: 1.1.1.1\nresovler: 8.8.8.8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected unknown field error")
	}
}

func TestValidateResolvers(t *testing.T) {
	if err := validate(Config{Resolver: "https://1.1.1.1"}); err == nil {
		t.Fatal("expected invalid default resolver error")
	}
	if err := validate(Config{Profiles: map[string][]string{"empty": {}}}); err == nil {
		t.Fatal("expected empty profile error")
	}
	if err := validate(Config{Profiles: map[string][]string{"ok": {"8.8.8.8"}}}); err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
}
