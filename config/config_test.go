package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOrCreateWritesDefault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	cfg, created, err := LoadOrCreate(path)
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	if !created {
		t.Fatal("expected default config to be created")
	}
	if cfg.Server.Host != "127.0.0.1" || cfg.Server.Port != 8080 {
		t.Fatalf("unexpected listen address: %s", cfg.Addr())
	}
	if cfg.Database.Path != "data/wirelite.db" {
		t.Fatalf("unexpected database path: %s", cfg.Database.Path)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("config file missing: %v", err)
	}
}

func TestLoadRejectsInvalidPort(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := []byte("server:\n  host: 127.0.0.1\n  port: 70000\ndatabase:\n  path: data/wirelite.db\nlog:\n  level: info\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected invalid port to fail")
	}
}

func TestLoadAppliesDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  port: 9090\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Host != "127.0.0.1" || cfg.Server.Port != 9090 {
		t.Fatalf("unexpected listen address: %s", cfg.Addr())
	}
	if cfg.Log.Level != "info" {
		t.Fatalf("unexpected log level: %s", cfg.Log.Level)
	}
	if cfg.WireGuard.Interface != "wg0" || cfg.WireGuard.Network != "10.8.0.0/24" {
		t.Fatalf("unexpected wireguard defaults: %+v", cfg.WireGuard)
	}
	if cfg.WireGuard.DNS != "1.1.1.1" || cfg.WireGuard.AllowedIPs != "0.0.0.0/0" {
		t.Fatalf("unexpected client defaults: %+v", cfg.WireGuard)
	}
}

func TestEnsureSecretsGeneratesPassword(t *testing.T) {
	cfg := Default()
	changed, err := cfg.EnsureSecrets()
	if err != nil {
		t.Fatal(err)
	}
	if !changed || cfg.Admin.Password == "" {
		t.Fatal("expected generated admin password")
	}
}
