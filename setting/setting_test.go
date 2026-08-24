package setting

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-ini/ini"
)

func TestReplaceDefaultSecretsAndPersist(t *testing.T) {
	cfg, err := ini.Load([]byte("[altcha]\nHMAC_SECRET = change-me-hmac-secret\nHMAC_KEY_SECRET = change-me-key-secret\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	changed, err := replaceDefaultSecrets(cfg)
	if err != nil || !changed {
		t.Fatalf("replaceDefaultSecrets = %v, %v; want true, nil", changed, err)
	}
	first := cfg.Section("altcha").Key("HMAC_SECRET").String()
	second := cfg.Section("altcha").Key("HMAC_KEY_SECRET").String()
	if strings.HasPrefix(first, "change-me-") || strings.HasPrefix(second, "change-me-") || first == second {
		t.Fatalf("insecure generated secrets: %q, %q", first, second)
	}

	path := filepath.Join(t.TempDir(), "app.ini")
	if err := saveConfigAtomic(cfg, path); err != nil {
		t.Fatalf("saveConfigAtomic: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("mode = %o, want 600", info.Mode().Perm())
	}
	reloaded, err := ini.Load(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.Section("altcha").Key("HMAC_SECRET").String() != first {
		t.Fatal("persisted secret changed")
	}
	changed, err = replaceDefaultSecrets(reloaded)
	if err != nil || changed {
		t.Fatalf("second replacement = %v, %v; want false, nil", changed, err)
	}
}

func TestReplaceDefaultSecretsPreservesConfiguredValues(t *testing.T) {
	cfg, err := ini.Load([]byte("[altcha]\nHMAC_SECRET = configured-one\nHMAC_KEY_SECRET = configured-two\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	changed, err := replaceDefaultSecrets(cfg)
	if err != nil || changed {
		t.Fatalf("replaceDefaultSecrets = %v, %v; want false, nil", changed, err)
	}
}
