package main

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

// Импорт легаси-конфига (поля vk/srv/sec без profiles) обязан сразу создать
// профиль — иначе список профилей появился бы только после перезапуска.
func TestApplyImportedConfigMigratesLegacy(t *testing.T) {
	a := &App{configFile: filepath.Join(t.TempDir(), "config.json")}
	a.cfg = Config{DeviceID: "dev-123"}

	a.cfgMu.Lock()
	a.applyImportedConfigLocked(Config{VK: "hash", Srv: "1.2.3.4:56000", Sec: "secret"})
	a.cfgMu.Unlock()

	if a.cfg.DeviceID != "dev-123" {
		t.Errorf("DeviceID = %q, ожидался сохранённый dev-123", a.cfg.DeviceID)
	}
	if len(a.cfg.Profiles) != 1 || a.cfg.Profiles[0].Name != "Профиль 1" {
		t.Fatalf("профиль не создан: %+v", a.cfg.Profiles)
	}
	if a.cfg.ActiveProfile != "Профиль 1" {
		t.Errorf("ActiveProfile = %q, ожидался Профиль 1", a.cfg.ActiveProfile)
	}
	if a.cfg.VK != "" || a.cfg.Srv != "" || a.cfg.Sec != "" {
		t.Errorf("легаси-поля не очищены: vk=%q srv=%q sec=%q", a.cfg.VK, a.cfg.Srv, a.cfg.Sec)
	}
}

// Импорт профильного конфига не трогает профили и активный профиль.
func TestApplyImportedConfigKeepsProfiles(t *testing.T) {
	a := &App{configFile: filepath.Join(t.TempDir(), "config.json")}
	a.cfg = Config{DeviceID: "dev-123"}

	a.cfgMu.Lock()
	a.applyImportedConfigLocked(Config{
		Profiles:      []ConnProfile{{Name: "X", VK: "hash"}},
		ActiveProfile: "X",
	})
	a.cfgMu.Unlock()

	if len(a.cfg.Profiles) != 1 || a.cfg.Profiles[0].Name != "X" {
		t.Fatalf("профили потеряны: %+v", a.cfg.Profiles)
	}
	if a.cfg.ActiveProfile != "X" {
		t.Errorf("ActiveProfile = %q, ожидался X", a.cfg.ActiveProfile)
	}
}

func TestConfigNewFieldsDefaultsAndRoundTrip(t *testing.T) {
	dir := t.TempDir()
	a := &App{configFile: filepath.Join(dir, "config.json")}
	a.loadConfig()

	if a.cfg.ConnMode != "vpn" || a.cfg.RawPort != defaultRawPort ||
		a.cfg.VKAuth != "account" || !a.cfg.VKTeams || a.cfg.AccountPerHash != "8" {
		t.Fatalf("defaults = conn:%q raw:%q auth:%q teams:%v perHash:%q",
			a.cfg.ConnMode, a.cfg.RawPort, a.cfg.VKAuth, a.cfg.VKTeams, a.cfg.AccountPerHash)
	}

	a.cfg = Config{
		DeviceID:       "dev-1",
		ConnMode:       "raw",
		RawPort:        "56004",
		VKAuth:         "account",
		VKTeams:        false,
		AccountPerHash: "10",
		VKLoggedIn:     true,
		Profiles:       []ConnProfile{{Name: "P", ConnMode: "raw"}},
	}
	if err := a.persistConfig(); err != nil {
		t.Fatal(err)
	}

	b := &App{configFile: a.configFile}
	b.loadConfig()
	if b.cfg.ConnMode != "raw" || b.cfg.RawPort != "56004" ||
		b.cfg.VKAuth != "account" || b.cfg.VKTeams || b.cfg.AccountPerHash != "10" || !b.cfg.VKLoggedIn {
		t.Fatalf("loaded = conn:%q raw:%q auth:%q teams:%v perHash:%q logged:%v",
			b.cfg.ConnMode, b.cfg.RawPort, b.cfg.VKAuth, b.cfg.VKTeams, b.cfg.AccountPerHash, b.cfg.VKLoggedIn)
	}
	if len(b.cfg.Profiles) != 1 || b.cfg.Profiles[0].ConnMode != "raw" {
		t.Fatalf("profiles = %+v", b.cfg.Profiles)
	}
}

func TestSaveConfigPreservesVKLoggedInAndNormalizes(t *testing.T) {
	a := &App{
		configFile: filepath.Join(t.TempDir(), "config.json"),
		cfg:        Config{VKLoggedIn: true},
	}
	a.SaveConfig(Config{ConnMode: " RAW ", RawPort: "70000", VKAuth: "", VKTeams: true, AccountPerHash: "99"})
	if a.cfg.ConnMode != "raw" || a.cfg.RawPort != defaultRawPort ||
		a.cfg.VKAuth != "account" || !a.cfg.VKTeams || a.cfg.AccountPerHash != "10" || !a.cfg.VKLoggedIn {
		t.Fatalf("saved = conn:%q raw:%q auth:%q teams:%v perHash:%q logged:%v",
			a.cfg.ConnMode, a.cfg.RawPort, a.cfg.VKAuth, a.cfg.VKTeams, a.cfg.AccountPerHash, a.cfg.VKLoggedIn)
	}
}

func TestExportImportNewFields(t *testing.T) {
	a := &App{cfg: Config{
		DeviceID:       "dev-1",
		ConnMode:       "raw",
		RawPort:        "56004",
		VKAuth:         "account",
		VKTeams:        true,
		AccountPerHash: "9",
		VKLoggedIn:     true,
		Profiles:       []ConnProfile{{Name: "P", ConnMode: "raw"}},
	}}
	var exported Config
	if err := json.Unmarshal([]byte(a.ExportConfig()), &exported); err != nil {
		t.Fatalf("export JSON: %v", err)
	}
	if exported.ConnMode != "raw" || exported.RawPort != "56004" ||
		exported.VKAuth != "account" || !exported.VKTeams || exported.AccountPerHash != "9" {
		t.Fatalf("exported = %+v", exported)
	}

	b := &App{cfg: Config{DeviceID: "keep"}}
	b.applyImportedConfigLocked(exported)
	if b.cfg.DeviceID != "keep" || b.cfg.ConnMode != "raw" || b.cfg.RawPort != "56004" ||
		b.cfg.VKAuth != "account" || !b.cfg.VKTeams || b.cfg.AccountPerHash != "9" || b.cfg.VKLoggedIn {
		t.Fatalf("imported = %+v", b.cfg)
	}
	if len(b.cfg.Profiles) != 1 || b.cfg.Profiles[0].ConnMode != "raw" {
		t.Fatalf("imported profiles = %+v", b.cfg.Profiles)
	}
}

func TestProfileConnModeRoundTrip(t *testing.T) {
	a := &App{configFile: filepath.Join(t.TempDir(), "config.json")}
	a.SaveProfile(ConnProfile{Name: "P1", ConnMode: "raw"})
	a.SaveProfile(ConnProfile{Name: "P2"})
	profiles := a.GetProfiles()
	if len(profiles) != 2 || profiles[0].ConnMode != "raw" || profiles[1].ConnMode != "vpn" {
		t.Fatalf("profiles = %+v", profiles)
	}
}
