package api

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"wirelite/service"
)

// TrafficHandler serves traffic statistics.
type TrafficHandler struct {
	Traffic *service.TrafficService
}

// Summary returns totals, per-client traffic, and history.
func (h *TrafficHandler) Summary(c *gin.Context) {
	hours, _ := strconv.Atoi(c.DefaultQuery("hours", "24"))
	report, err := h.Traffic.Report(hours)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to load traffic"})
		return
	}
	c.JSON(http.StatusOK, report)
}

// Collect triggers an immediate traffic sample.
func (h *TrafficHandler) Collect(c *gin.Context) {
	if err := h.Traffic.Collect(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to collect traffic"})
		return
	}
	h.Summary(c)
}
