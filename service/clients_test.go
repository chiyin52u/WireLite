package service

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wirelite/database"
	"wirelite/wireguard"
)

func TestClientLifecycleSyncsPeers(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "wirelite.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	fake := wireguard.NewFake("wg0", true)
	svc := NewClientService(db, fake, "wg0", "10.8.0.0/24", "10.8.0.1", t.TempDir())
	if err := svc.EnsureServerKeys(); err != nil {
		t.Fatal(err)
	}

	created, err := svc.Create("office-pc")
	if err != nil {
		t.Fatal(err)
	}
	if created.Address != "10.8.0.2" {
		t.Fatalf("address = %s, want 10.8.0.2", created.Address)
	}
	if !fake.HasPeer(created.PublicKey) {
		t.Fatal("expected peer to be added")
	}
	if fake.BackupCount() == 0 {
		t.Fatal("expected backup before peer change")
	}

	if err := fake.SetHandshake(created.PublicKey, time.Now()); err != nil {
		t.Fatal(err)
	}
	listed, err := svc.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || !listed[0].Online || listed[0].LastHandshake == nil {
		t.Fatalf("unexpected list: %+v", listed)
	}

	disabled, err := svc.SetEnabled(created.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if disabled.Enabled || fake.HasPeer(created.PublicKey) {
		t.Fatal("disable must remove the live peer")
	}

	if _, err := svc.SetEnabled(created.ID, true); err != nil {
		t.Fatal(err)
	}
	if !fake.HasPeer(created.PublicKey) {
		t.Fatal("enable must restore the live peer")
	}

	if err := svc.Delete(created.ID); err != nil {
		t.Fatal(err)
	}
	if fake.HasPeer(created.PublicKey) {
		t.Fatal("delete must remove the live peer")
	}
}

func TestCreateWithoutInterfaceStillAllocatesIP(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "wirelite.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	svc := NewClientService(db, wireguard.NewFake("wg0", false), "wg0", "10.8.0.0/24", "10.8.0.1", t.TempDir())
	created, err := svc.Create("laptop")
	if err != nil {
		t.Fatal(err)
	}
	if created.Address != "10.8.0.2" || created.Synced {
		t.Fatalf("unexpected client: %+v", created)
	}
}

func TestCreateRejectsDuplicateName(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "wirelite.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	svc := NewClientService(db, wireguard.NewFake("wg0", false), "wg0", "10.8.0.0/24", "10.8.0.1", t.TempDir())
	if _, err := svc.Create("phone"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create("phone"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected duplicate name error, got %v", err)
	}
}
