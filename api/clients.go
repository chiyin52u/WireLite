package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"wirelite/service"
)

// ClientHandler serves client management APIs.
type ClientHandler struct {
	Clients *service.ClientService
}

type createClientRequest struct {
	Name string `json:"name"`
}

// List returns all clients.
func (h *ClientHandler) List(c *gin.Context) {
	items, err := h.Clients.List()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to list clients"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

// Get returns one client.
func (h *ClientHandler) Get(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	item, err := h.Clients.Get(id)
	if err != nil {
		writeClientError(c, err)
		return
	}
	c.JSON(http.StatusOK, item)
}

// Create adds a client and allocates a VPN address.
func (h *ClientHandler) Create(c *gin.Context) {
	var req createClientRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid client payload"})
		return
	}
	item, err := h.Clients.Create(req.Name)
	if err != nil {
		writeClientError(c, err)
		return
	}
	c.JSON(http.StatusCreated, item)
}

// Enable turns a client on and restores its peer when the interface exists.
func (h *ClientHandler) Enable(c *gin.Context) {
	h.setEnabled(c, true)
}

// Disable turns a client off and removes its live peer.
func (h *ClientHandler) Disable(c *gin.Context) {
	h.setEnabled(c, false)
}

// Delete removes a client.
func (h *ClientHandler) Delete(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	if err := h.Clients.Delete(id); err != nil {
		writeClientError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// Status reports WireGuard interface detection.
func (h *ClientHandler) Status(c *gin.Context) {
	c.JSON(http.StatusOK, h.Clients.InterfaceStatus())
}

func (h *ClientHandler) setEnabled(c *gin.Context, enabled bool) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	item, err := h.Clients.SetEnabled(id, enabled)
	if err != nil {
		writeClientError(c, err)
		return
	}
	c.JSON(http.StatusOK, item)
}

func parseID(c *gin.Context) (int64, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid client id"})
		return 0, false
	}
	return id, true
}

func writeClientError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, service.ErrInvalidName), errors.Is(err, service.ErrDuplicateName), errors.Is(err, service.ErrEndpointRequired):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "client operation failed"})
	}
}
