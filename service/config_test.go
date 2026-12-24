package service

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"wirelite/database"
	"wirelite/wireguard"
)

func TestGenerateConfigAndQRCode(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "wirelite.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	svc := NewClientService(db, wireguard.NewFake("wg0", true), "wg0", "10.8.0.0/24", "10.8.0.1", t.TempDir())
	if err := svc.EnsureServerKeys(); err != nil {
		t.Fatal(err)
	}
	svc.SetProfile(ClientProfile{
		Endpoint:            "vpn.example.com",
		DNS:                 "1.1.1.1",
		AllowedIPs:          "0.0.0.0/0",
		ListenPort:          51820,
		PersistentKeepalive: 25,
	})

	created, err := svc.Create("Office PC")
	if err != nil {
		t.Fatal(err)
	}
	stored, err := db.GetClient(created.ID)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := svc.GenerateConfig(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Filename != "Office-PC.conf" {
		t.Fatalf("filename = %s", cfg.Filename)
	}
	for _, want := range []string{
		"PrivateKey = " + stored.PrivateKey,
		"Address = 10.8.0.2/32",
		"DNS = 1.1.1.1",
		"PublicKey = server-public-key",
		"Endpoint = vpn.example.com:51820",
		"AllowedIPs = 0.0.0.0/0",
		"PersistentKeepalive = 25",
	} {
		if !strings.Contains(cfg.Config, want) {
			t.Fatalf("config missing %q:\n%s", want, cfg.Config)
		}
	}

	png, err := svc.GenerateQRCode(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(png, []byte{0x89, 0x50, 0x4e, 0x47}) {
		t.Fatal("qr code is not a png")
	}
}

func TestGenerateConfigRequiresEndpoint(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "wirelite.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	svc := NewClientService(db, wireguard.NewFake("wg0", false), "wg0", "10.8.0.0/24", "10.8.0.1", t.TempDir())
	if err := svc.EnsureServerKeys(); err != nil {
		t.Fatal(err)
	}
	created, err := svc.Create("laptop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GenerateConfig(created.ID); err != ErrEndpointRequired {
		t.Fatalf("got %v, want endpoint required", err)
	}
}
