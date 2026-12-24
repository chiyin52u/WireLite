package api

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"wirelite/database"
)

// HealthHandler serves the process health check.
type HealthHandler struct {
	DB *database.DB
}

type healthResponse struct {
	Status   string `json:"status"`
	Service  string `json:"service"`
	Database string `json:"database"`
}

// Check reports process and SQLite availability.
func (h *HealthHandler) Check(c *gin.Context) {
	if h.DB == nil {
		c.JSON(http.StatusServiceUnavailable, healthResponse{
			Status:   "error",
			Service:  "wirelite",
			Database: "unavailable",
		})
		return
	}
	if err := h.DB.Ping(); err != nil {
		c.JSON(http.StatusServiceUnavailable, healthResponse{
			Status:   "error",
			Service:  "wirelite",
			Database: "unavailable",
		})
		return
	}
	c.JSON(http.StatusOK, healthResponse{
		Status:   "ok",
		Service:  "wirelite",
		Database: "ok",
	})
}
