package api

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"wirelite/service"
)

// SettingsHandler serves basic settings.
type SettingsHandler struct {
	Settings *service.SettingsService
}

// Get returns current settings.
func (h *SettingsHandler) Get(c *gin.Context) {
	c.JSON(http.StatusOK, h.Settings.Get())
}

// Update saves settings.
func (h *SettingsHandler) Update(c *gin.Context) {
	var req service.SettingsView
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid settings payload"})
		return
	}
	updated, err := h.Settings.Update(req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, updated)
}
