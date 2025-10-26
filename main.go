package main

import (
	"net/http"
	"os"
	"time"
	"myproject/auth"
	"myproject/http/middleware"
	"github.com/gin-gonic/gin"
)

func main() {
	//拿取secrectKey
	secrect := os.Getenv("JWT_SECRECT")
	if secrect == "" {
		secrect = "please change secrect"
	}

	j := auth.NewJWT(secrect)

	r := gin.Default()

	r.POST("/login", func(ctx *gin.Context) {
		//模擬從DB拿userID，token效期15mins
		token, err := j.GenerateToken("user-123", 15*time.Minute)
		if err != nil {
			ctx.JSON(http.StatusInternalServerError, gin.H{"error": "login failed"})
			return
		}
		ctx.JSON(http.StatusOK, gin.H{"token": token})
	})

	//建立需要通過JWT驗證的Group
	authed := r.Group("/", middleware.JWTAuth(j))
	authed.GET("/user", func(ctx *gin.Context) {
		if uid, ok := middleware.UIDFrom(ctx); ok {
			ctx.JSON(http.StatusOK, gin.H{"uid": uid})
			return
		}
	})

	_ = r.Run(":8080")
}