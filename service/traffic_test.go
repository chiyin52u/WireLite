package service

import (
	"path/filepath"
	"testing"

	"wirelite/database"
	"wirelite/wireguard"
)

func TestCollectHandlesCounterResetAndRestart(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "wirelite.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	fake := wireguard.NewFake("wg0", true)
	clients := NewClientService(db, fake, "wg0", "10.8.0.0/24", "10.8.0.1", t.TempDir())
	created, err := clients.Create("phone")
	if err != nil {
		t.Fatal(err)
	}
	traffic := NewTrafficService(db, clients, fake)

	if err := fake.SetTraffic(created.PublicKey, 100, 200); err != nil {
		t.Fatal(err)
	}
	if err := traffic.Collect(); err != nil {
		t.Fatal(err)
	}
	if err := fake.SetTraffic(created.PublicKey, 150, 260); err != nil {
		t.Fatal(err)
	}
	if err := traffic.Collect(); err != nil {
		t.Fatal(err)
	}

	restarted := NewTrafficService(db, clients, fake)
	if err := restarted.Collect(); err != nil {
		t.Fatal(err)
	}
	report, err := restarted.Report(24)
	if err != nil {
		t.Fatal(err)
	}
	if report.UploadBytes != 150 || report.DownloadBytes != 260 {
		t.Fatalf("after restart totals = %d/%d", report.UploadBytes, report.DownloadBytes)
	}

	if err := fake.SetTraffic(created.PublicKey, 20, 30); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Collect(); err != nil {
		t.Fatal(err)
	}
	report, err = restarted.Report(24)
	if err != nil {
		t.Fatal(err)
	}
	if report.UploadBytes != 170 || report.DownloadBytes != 290 {
		t.Fatalf("after reset totals = %d/%d", report.UploadBytes, report.DownloadBytes)
	}
	if len(report.History) == 0 {
		t.Fatal("expected history samples")
	}
}
