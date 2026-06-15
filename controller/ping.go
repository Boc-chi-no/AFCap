package controller

import (
	"github.com/gin-gonic/gin"
)

// Ping Verify that the server is available.
// Usage:
// Just hit {BasePath}/ping
func Ping(c *gin.Context) {
	c.JSON(200, gin.H{"status": "ok"})
}
