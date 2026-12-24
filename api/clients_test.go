package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"

	"wirelite/database"
	"wirelite/service"
	"wirelite/wireguard"
)

func TestManagementRequiresAuth(t *testing.T) {
	router, _ := testRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/api/clients", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestClientAPIHidesPrivateKey(t *testing.T) {
	router, password := testRouter(t)
	token := login(t, router, password)

	createReq := httptest.NewRequest(http.MethodPost, "/api/clients", bytes.NewBufferString(`{"name":"macbook"}`))
	createReq.Header.Set("Authorization", "Bearer "+token)
	createReq.Header.Set("Content-Type", "application/json")
	createRec := httptest.NewRecorder()
	router.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create status = %d body = %s", createRec.Code, createRec.Body.String())
	}
	if bytes.Contains(createRec.Body.Bytes(), []byte("private")) {
		t.Fatalf("private key leaked: %s", createRec.Body.String())
	}

	var created service.ClientView
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Address != "10.8.0.2" {
		t.Fatalf("address = %s", created.Address)
	}

	statusReq := httptest.NewRequest(http.MethodGet, "/api/wireguard/status", nil)
	statusReq.Header.Set("Authorization", "Bearer "+token)
	statusRec := httptest.NewRecorder()
	router.ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("status code = %d", statusRec.Code)
	}
}

func testRouter(t *testing.T) (*gin.Engine, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, err := database.Open(filepath.Join(t.TempDir(), "wirelite.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	clients := service.NewClientService(db, wireguard.NewFake("wg0", true), "wg0", "10.8.0.0/24", "10.8.0.1", t.TempDir())
	if err := clients.EnsureServerKeys(); err != nil {
		t.Fatal(err)
	}
	password := "test-password"
	return NewRouter(Dependencies{
		DB:      db,
		Auth:    service.NewAuth(password),
		Clients: clients,
	}), password
}

func login(t *testing.T, router *gin.Engine, password string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"password":"`+password+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login status = %d body = %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body.Token
}
