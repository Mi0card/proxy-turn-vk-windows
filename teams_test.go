package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Старый конфиг без vk_teams должен включать VK Teams — как в upstream, где
// отсутствующий ключ vk_teams_creds трактуется как true.
func TestOldConfigDefaultsToTeams(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"device_id":"d","vk_auth":"account"}`), 0600); err != nil {
		t.Fatal(err)
	}

	a := &App{configFile: path}
	a.loadConfig()

	if !a.cfg.VKTeams {
		t.Fatal("старый конфиг без vk_teams обязан включать VK Teams")
	}
}

// Явный выбор аккаунта VK (vk_teams=false) обязан переживать перезагрузку.
func TestExplicitAccountKeepsTeamsDisabled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"device_id":"d","vk_auth":"account","vk_teams":false}`), 0600); err != nil {
		t.Fatal(err)
	}

	a := &App{configFile: path}
	a.loadConfig()

	if a.cfg.VKTeams {
		t.Fatal("явный vk_teams=false не должен сбрасываться в true")
	}
}

func TestResolveTunnelStart(t *testing.T) {
	if vk, n := resolveTunnelStart("old-hash", "44", "teams", "8"); vk != "vkteams" || n != 36 {
		t.Errorf("teams 44 = %q/%d, want vkteams/36", vk, n)
	}
	if vk, n := resolveTunnelStart("old-hash", "162", "teams", "8"); vk != "vkteams" || n != 54 {
		t.Errorf("teams 162 = %q/%d, want vkteams/54", vk, n)
	}
	if vk, n := resolveTunnelStart("a,b", "1", "account", "3"); vk != "a,b" || n != 6 {
		t.Errorf("account = %q/%d, want a,b/6", vk, n)
	}
	if vk, n := resolveTunnelStart("hash", "27", "anonymous", "8"); vk != "hash" || n != 27 {
		t.Errorf("anonymous = %q/%d, want hash/27", vk, n)
	}
}

func TestBuildClientArgsTeams(t *testing.T) {
	args := buildClientArgs("srv:56000", "vkteams", "secret", "127.0.0.1:9000",
		"dev", "auto", "unified", "raw", "teams", "8", "C:/tmp/vk.json", "C:/tmp/teams.json", 54)
	line := strings.Join(args, " ")

	for _, want := range []string{"-vk-auth teams", "-teams-cache C:/tmp/teams.json", "-obfs unified", "-mode raw", "-n 54"} {
		if !strings.Contains(line, want) {
			t.Errorf("teams args missing %q: %s", want, line)
		}
	}
	for _, unwanted := range []string{"-account-per-hash", "-vk-creds-file", "C:/tmp/vk.json"} {
		if strings.Contains(line, unwanted) {
			t.Errorf("teams args must not contain %q: %s", unwanted, line)
		}
	}
}

func TestBuildClientArgsAnonymous(t *testing.T) {
	args := buildClientArgs("srv:56000", "hash", "secret", "127.0.0.1:9000",
		"dev", "auto", "audio", "vpn", "anonymous", "8", "C:/tmp/vk.json", "C:/tmp/teams.json", 27)
	line := strings.Join(args, " ")

	if !strings.Contains(line, "-vk-auth anonymous") {
		t.Errorf("anonymous auth missing: %s", line)
	}
	for _, unwanted := range []string{"-account-per-hash", "-vk-creds-file", "-teams-cache", "-obfs"} {
		if strings.Contains(line, unwanted) {
			t.Errorf("anonymous args must not contain %q: %s", unwanted, line)
		}
	}
}

func TestVkGenerateHashesRejectsTeams(t *testing.T) {
	a := &App{cfg: Config{VKTeams: true, VKAuth: "account"}}
	if res := a.VkGenerateHashes(1); res.Error == "" {
		t.Fatal("VkGenerateHashes must refuse while VKTeams is enabled")
	}
}

func TestSaveConfigKeepsExplicitTeamsDisabled(t *testing.T) {
	a := &App{configFile: filepath.Join(t.TempDir(), "config.json"), cfg: Config{VKTeams: true}}
	a.SaveConfig(Config{VKAuth: "account", VKTeams: false})
	if a.cfg.VKTeams {
		t.Fatal("SaveConfig must preserve explicit vk_teams=false")
	}
}

func TestImportKeepsExplicitTeamsDisabled(t *testing.T) {
	a := &App{}
	a.applyImportedConfigLocked(Config{VKAuth: "account", VKTeams: false})
	if a.cfg.VKTeams {
		t.Fatal("import must preserve explicit vk_teams=false")
	}
}

func TestBuildClientArgsAccount(t *testing.T) {
	args := buildClientArgs("srv:56000", "hash", "secret", "127.0.0.1:9000",
		"dev", "auto", "audio", "vpn", "account", "8", "C:/tmp/vk.json", "C:/tmp/teams.json", 8)
	line := strings.Join(args, " ")

	for _, want := range []string{"-vk-auth account", "-account-per-hash 8", "-vk-creds-file C:/tmp/vk.json"} {
		if !strings.Contains(line, want) {
			t.Errorf("account args missing %q: %s", want, line)
		}
	}
	for _, unwanted := range []string{"-teams-cache", "-obfs"} {
		if strings.Contains(line, unwanted) {
			t.Errorf("account args must not contain %q: %s", unwanted, line)
		}
	}
}
