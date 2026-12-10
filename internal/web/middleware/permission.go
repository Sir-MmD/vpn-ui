package middleware

import (
	"net/http"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/web/session"

	"github.com/gin-gonic/gin"
)

// RequirePermission gates a route on the logged-in admin's permission mask.
// Super admins bypass the mask through User.Can.
func RequirePermission(perm model.Permission) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := session.GetLoginUser(c)
		if user == nil {
			deny(c, http.StatusUnauthorized)
			return
		}
		if !user.Can(perm) {
			deny(c, http.StatusForbidden)
			return
		}
		c.Next()
	}
}

// RequireSuperAdmin gates a route on the super-admin role. Only the super admin
// may manage admins, resellers, panel updates, backups, and other
// escalation-class actions.
func RequireSuperAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		user := session.GetLoginUser(c)
		if user == nil {
			deny(c, http.StatusUnauthorized)
			return
		}
		if !user.Enable || !user.IsSuperAdmin {
			deny(c, http.StatusForbidden)
			return
		}
		c.Next()
	}
}

func deny(c *gin.Context, status int) {
	c.AbortWithStatusJSON(status, gin.H{
		"success": false,
		"msg":     http.StatusText(status),
	})
}
