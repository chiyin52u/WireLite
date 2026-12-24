package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"wirelite/database"
	"wirelite/service"
	"wirelite/wireguard"
)

func TestClientConfigDownloadAndQRCode(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.Open(filepath.Join(t.TempDir(), "wirelite.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	clients := service.NewClientService(db, wireguard.NewFake("wg0", true), "wg0", "10.8.0.0/24", "10.8.0.1", t.TempDir())
	if err := clients.EnsureServerKeys(); err != nil {
		t.Fatal(err)
	}
	clients.SetProfile(service.ClientProfile{
		Endpoint:            "vpn.example.com",
		DNS:                 "1.1.1.1",
		AllowedIPs:          "0.0.0.0/0",
		ListenPort:          51820,
		PersistentKeepalive: 25,
	})
	created, err := clients.Create("macbook")
	if err != nil {
		t.Fatal(err)
	}

	password := "test-password"
	router := NewRouter(Dependencies{
		DB:      db,
		Auth:    service.NewAuth(password),
		Clients: clients,
	})
	token := login(t, router, password)
	id := strconv.FormatInt(created.ID, 10)

	unauth := httptest.NewRequest(http.MethodGet, "/api/clients/"+id+"/config", nil)
	unauthRec := httptest.NewRecorder()
	router.ServeHTTP(unauthRec, unauth)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d", unauthRec.Code)
	}

	cfgReq := httptest.NewRequest(http.MethodGet, "/api/clients/"+id+"/config", nil)
	cfgReq.Header.Set("Authorization", "Bearer "+token)
	cfgRec := httptest.NewRecorder()
	router.ServeHTTP(cfgRec, cfgReq)
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("config status = %d body = %s", cfgRec.Code, cfgRec.Body.String())
	}
	var cfg service.ClientConfig
	if err := json.Unmarshal(cfgRec.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Filename != "macbook.conf" || !strings.Contains(cfg.Config, "Endpoint = vpn.example.com:51820") {
		t.Fatalf("unexpected config payload: %+v", cfg)
	}

	dlReq := httptest.NewRequest(http.MethodGet, "/api/clients/"+id+"/config.conf", nil)
	dlReq.Header.Set("Authorization", "Bearer "+token)
	dlRec := httptest.NewRecorder()
	router.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK {
		t.Fatalf("download status = %d", dlRec.Code)
	}
	if !strings.Contains(dlRec.Header().Get("Content-Disposition"), "macbook.conf") {
		t.Fatalf("missing download filename: %s", dlRec.Header().Get("Content-Disposition"))
	}
	if !strings.Contains(dlRec.Body.String(), "[Interface]") {
		t.Fatal("download body is not a wireguard config")
	}

	qrReq := httptest.NewRequest(http.MethodGet, "/api/clients/"+id+"/qrcode", nil)
	qrReq.Header.Set("Authorization", "Bearer "+token)
	qrRec := httptest.NewRecorder()
	router.ServeHTTP(qrRec, qrReq)
	if qrRec.Code != http.StatusOK {
		t.Fatalf("qr status = %d", qrRec.Code)
	}
	if qrRec.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("qr content type = %s", qrRec.Header().Get("Content-Type"))
	}
	if !bytes.HasPrefix(qrRec.Body.Bytes(), []byte{0x89, 0x50, 0x4e, 0x47}) {
		t.Fatal("qr body is not png")
	}
}
