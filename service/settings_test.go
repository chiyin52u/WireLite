package service

import (
	"path/filepath"
	"testing"

	"wirelite/config"
	"wirelite/database"
	"wirelite/wireguard"
)

func TestUpdateSettingsPersistsAndAppliesListenPort(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := config.Default()
	cfg.Admin.Password = "secret"
	cfg.WireGuard.Endpoint = "vpn.example.com"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	db, err := database.Open(filepath.Join(dir, "wirelite.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	fake := wireguard.NewFake("wg0", true)
	clients := NewClientService(db, fake, "wg0", "10.8.0.0/24", "10.8.0.1", dir)
	settings := NewSettingsService(cfgPath, cfg, db, clients, fake)

	updated, err := settings.Update(SettingsView{
		Interface:  "wg0",
		ListenPort: 51821,
		Network:    "10.8.0.0/24",
		Endpoint:   "vpn.example.com",
		DNS:        "1.1.1.1",
		AllowedIPs: "10.8.0.0/24",
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.ListenPort != 51821 || updated.AllowedIPs != "10.8.0.0/24" {
		t.Fatalf("unexpected settings: %+v", updated)
	}
	if fake.Detect("wg0").ListenPort != 51821 {
		t.Fatal("listen port was not applied to the running interface")
	}
	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.WireGuard.ListenPort != 51821 {
		t.Fatal("settings were not saved")
	}
}

func TestEnsureListenPortAppliesConfiguredPort(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "wirelite.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	fake := wireguard.NewFake("wg0", true)
	clients := NewClientService(db, fake, "wg0", "10.8.0.0/24", "10.8.0.1", t.TempDir())
	clients.SetProfile(ClientProfile{ListenPort: 51821})
	if err := clients.EnsureListenPort(); err != nil {
		t.Fatal(err)
	}
	if fake.Detect("wg0").ListenPort != 51821 {
		t.Fatal("configured listen port was not applied")
	}
}
