package main

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"
	"github.com/yunsur/douyin-mcp/configs"
)

// authMiddleware enforces a static Bearer token; empty token disables auth.
func authMiddleware(token string) gin.HandlerFunc {
	expected := []byte(token)
	return func(c *gin.Context) {
		if token == "" {
			c.Next()
			return
		}
		scheme, credentials, found := strings.Cut(c.GetHeader("Authorization"), " ")
		credentials = strings.TrimLeft(credentials, " ")
		if !found || !strings.EqualFold(scheme, "Bearer") ||
			subtle.ConstantTimeCompare([]byte(credentials), expected) != 1 {
			c.Header("WWW-Authenticate", "Bearer")
			respondError(c, http.StatusUnauthorized, "UNAUTHORIZED", "未授权", nil)
			c.Abort()
			return
		}
		c.Next()
	}
}

// corsMiddleware enables permissive CORS for local integrations.
func corsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", "*")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

// writePaths lists the HTTP route prefixes that change state on Douyin's
// side. Most read endpoints of this service are POST as well, so the gate
// cannot block by method alone; it matches paths with a boundary rule
// (exact, or followed by "/" or "_") so e.g. blocking "/video/comment"
// does not block the read route "/video/comments".
var writePaths = []string{
	"/api/v1/video/digg",
	"/api/v1/video/comment",
	"/api/v1/video/collect",
	"/api/v1/notices/delete",
	"/api/v1/user/history/clear",
	"/api/v1/live/comment",
	"/api/v1/live/like",
	"/api/v1/im/conversation/create",
	"/api/v1/im/conversation/mark_read",
	"/api/v1/im/conversation/setting",
	"/api/v1/im/conversation/leave",
	"/api/v1/im/conversation/share",
	"/api/v1/im/conversation/name",
	"/api/v1/im/conversation/kick",
	"/api/v1/im/message/recall",
	"/api/v1/im/message/delete",
	"/api/v1/im/send",
	"/api/v1/im/share",
	"/api/v1/publish",
	"/api/v1/creator/publish",
	"/api/v1/music/collect",
	"/api/v1/misc/social/history/write",
	"/api/v1/misc/social/following/seen",
	"/api/v1/login/phone",
}

// writeGateMiddleware blocks every state-changing HTTP route unless
// DOUYIN_ENABLE_WRITE is enabled. DELETE under /api/v1/ is always treated
// as a write (the only such route deletes the stored cookies).
func writeGateMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if configs.EnvBool("DOUYIN_ENABLE_WRITE", false) {
			c.Next()
			return
		}
		p := c.Request.URL.Path
		blocked := c.Request.Method == http.MethodDelete && strings.HasPrefix(p, "/api/v1/")
		if !blocked {
			for _, w := range writePaths {
				if p == w || strings.HasPrefix(p, w+"/") || strings.HasPrefix(p, w+"_") {
					blocked = true
					break
				}
			}
		}
		if blocked {
			respondError(c, http.StatusForbidden, "WRITE_DISABLED", "写操作未启用", nil)
			c.Abort()
			return
		}
		c.Next()
	}
}

// errorHandlingMiddleware converts panics into 500 responses.
func errorHandlingMiddleware() gin.HandlerFunc {
	return gin.CustomRecovery(func(c *gin.Context, recovered any) {
		logrus.Errorf("服务器内部错误: %v, path: %s", recovered, c.Request.URL.Path)
		respondError(c, http.StatusInternalServerError, "INTERNAL_ERROR", "服务器内部错误", recovered)
	})
}
