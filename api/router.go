package api

import (
	"io/fs"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"wirelite/database"
	"wirelite/service"
)

// Dependencies are the services required by the HTTP API.
type Dependencies struct {
	DB       *database.DB
	Auth     *service.Auth
	Clients  *service.ClientService
	Traffic  *service.TrafficService
	Settings *service.SettingsService
	WebFS    fs.FS
}

// NewRouter builds the HTTP API.
func NewRouter(deps Dependencies) *gin.Engine {
	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())
	_ = r.SetTrustedProxies(nil)

	health := &HealthHandler{DB: deps.DB}
	r.GET("/api/health", health.Check)

	authHandler := &AuthHandler{Auth: deps.Auth}
	r.POST("/api/login", authHandler.Login)

	if deps.Auth != nil && deps.Clients != nil {
		clients := &ClientHandler{Clients: deps.Clients}
		secured := r.Group("/api")
		secured.Use(RequireAuth(deps.Auth))
		secured.GET("/wireguard/status", clients.Status)
		secured.GET("/clients", clients.List)
		secured.POST("/clients", clients.Create)
		secured.GET("/clients/:id", clients.Get)
		secured.GET("/clients/:id/config", clients.ConfigJSON)
		secured.GET("/clients/:id/config.conf", clients.Download)
		secured.GET("/clients/:id/qrcode", clients.QRCode)
		secured.POST("/clients/:id/enable", clients.Enable)
		secured.POST("/clients/:id/disable", clients.Disable)
		secured.DELETE("/clients/:id", clients.Delete)

		if deps.Traffic != nil {
			traffic := &TrafficHandler{Traffic: deps.Traffic}
			secured.GET("/traffic", traffic.Summary)
			secured.POST("/traffic/collect", traffic.Collect)
		}
		if deps.Settings != nil {
			settings := &SettingsHandler{Settings: deps.Settings}
			secured.GET("/settings", settings.Get)
			secured.PUT("/settings", settings.Update)
		}
	}

	if deps.WebFS != nil {
		fileServer := http.FileServer(http.FS(deps.WebFS))
		r.NoRoute(func(c *gin.Context) {
			if strings.HasPrefix(c.Request.URL.Path, "/api/") {
				c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
				return
			}
			path := strings.TrimPrefix(c.Request.URL.Path, "/")
			if path == "" {
				path = "index.html"
			}
			if _, err := fs.Stat(deps.WebFS, path); err != nil {
				c.Request.URL.Path = "/"
				fileServer.ServeHTTP(c.Writer, c.Request)
				return
			}
			fileServer.ServeHTTP(c.Writer, c.Request)
		})
	}
	return r
}
