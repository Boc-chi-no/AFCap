package setting

import (
	"afcap/lib/tool"
	"afcap/model"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fatih/color"
	"github.com/go-ini/ini"
	"github.com/rakyll/statik/fs"
)

var Cfg model.Config

func InitSetting() {
	var err error

	if !tool.FileExist("./app.ini") {
		sfs, _ := fs.New()
		settingBytes, _ := fs.ReadFile(sfs, "/resources/app.ini")
		w, _ := os.OpenFile("./app.ini", os.O_WRONLY|os.O_CREATE, 0600)
		_, _ = w.Write(settingBytes)
		_ = w.Close()
		color.Set(color.FgYellow)
		defer color.Unset()
		_, _ = fmt.Fprintf(os.Stdout, "[WARN]  [%s] The configuration file does not exist and has been automatically generated\n", tool.Now())
	}

	cfgFile, err := ini.Load("app.ini")
	if err != nil {
		color.Set(color.FgMagenta)
		defer color.Unset()
		_, _ = fmt.Fprintf(os.Stdout, "[PANIC]  [%s] Fail to Load \u2018app.ini\u2019: %s\n", tool.Now(), err)
		os.Exit(0)
	}
	changed, err := replaceDefaultSecrets(cfgFile)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "[PANIC] [%s] Failed to generate secure secrets: %s\n", tool.Now(), err)
		os.Exit(1)
	}
	if changed {
		if err := saveConfigAtomic(cfgFile, "app.ini"); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "[PANIC] [%s] Failed to persist secure secrets: %s\n", tool.Now(), err)
			os.Exit(1)
		}
		_, _ = fmt.Fprintf(os.Stdout, "[WARN]  [%s] Replaced default HMAC secrets in app.ini\n", tool.Now())
	}
	err = cfgFile.MapTo(&Cfg)
	if err != nil {
		color.Set(color.FgMagenta)
		defer color.Unset()
		_, _ = fmt.Fprintf(os.Stdout, "[PANIC]  [%s] Fail to Map \u2018app.ini\u2019: %s\n", tool.Now(), err)
		os.Exit(0)
	}
}

func replaceDefaultSecrets(cfgFile *ini.File) (bool, error) {
	section := cfgFile.Section("altcha")
	keys := []string{"HMAC_SECRET", "HMAC_KEY_SECRET"}
	changed := false
	for _, name := range keys {
		key := section.Key(name)
		if !strings.HasPrefix(strings.TrimSpace(key.String()), "change-me-") {
			continue
		}
		secret, err := generateSecret()
		if err != nil {
			return false, err
		}
		key.SetValue(secret)
		changed = true
	}
	return changed, nil
}

func generateSecret() (string, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(random), nil
}

func saveConfigAtomic(cfgFile *ini.File, path string) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".app.ini-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := cfgFile.WriteTo(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
