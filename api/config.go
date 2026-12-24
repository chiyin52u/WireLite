package api

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// ConfigJSON returns the client configuration for copy and display.
func (h *ClientHandler) ConfigJSON(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	cfg, err := h.Clients.GenerateConfig(id)
	if err != nil {
		writeClientError(c, err)
		return
	}
	c.JSON(http.StatusOK, cfg)
}

// Download writes the client configuration as a .conf attachment.
func (h *ClientHandler) Download(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	cfg, err := h.Clients.GenerateConfig(id)
	if err != nil {
		writeClientError(c, err)
		return
	}
	c.Header("Content-Disposition", `attachment; filename="`+cfg.Filename+`"`)
	c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(cfg.Config))
}

// QRCode returns a PNG QR code of the client configuration.
func (h *ClientHandler) QRCode(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	png, err := h.Clients.GenerateQRCode(id)
	if err != nil {
		writeClientError(c, err)
		return
	}
	c.Data(http.StatusOK, "image/png", png)
}
