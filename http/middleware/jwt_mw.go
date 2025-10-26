package middleware

import (
	"myproject/auth"
	"net/http"
	"strings"
	"errors"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

const ctxKeyUID = "uid"

func JWTAuth(j *auth.JWT) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		//提取Authorization
		h := strings.TrimSpace(ctx.GetHeader("Authorization"))
		const prefix = "Bearer "
		//判斷開頭是否為Bearer 
		if !strings.HasPrefix(h, prefix) {
			ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing bearer token"})
			return
		}
		//提出token
		tokenString :=  strings.TrimSpace(h[len(prefix):])
		if tokenString == "" {
			ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing bearer token"})
			return
		}

		//取得userID
		userID, err := j.ValidateToken(tokenString)
		if err != nil {
			switch {
			case errors.Is(err, jwt.ErrTokenExpired):
				ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "token expired"})
			default:
				ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid token"})
			}
			return 
		}

		//把userID放進context
		ctx.Set(ctxKeyUID, userID)
		
		//到下一層Handler
		ctx.Next()
	}
}

func UIDFrom(ctx *gin.Context) (string, bool) {
	v, ok := ctx.Get(string(ctxKeyUID))
	if !ok {
		return "", false
	}
	s, _ := v.(string)
	return s, s!= ""
}