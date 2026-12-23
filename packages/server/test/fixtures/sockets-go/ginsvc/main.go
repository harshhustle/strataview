package main

import (
	"net/http"
	"os"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
)

var up = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

func feed(c *gin.Context) {
	conn, _ := up.Upgrade(c.Writer, c.Request, nil)
	defer conn.Close()
}

// NoAbort answers 401, but gin still runs the next handler.
func NoAbort(c *gin.Context) {
	if c.GetHeader("X-Token") != os.Getenv("TOKEN") {
		c.JSON(401, gin.H{"error": "unauthorized"})
		return
	}
	c.Next()
}

func SessionUser(c *gin.Context) {
	s := sessions.Default(c)
	if s.Get("user_id") == nil {
		c.AbortWithStatusJSON(401, gin.H{"error": "unauthorized"})
		return
	}
	c.Next()
}

func WhenSent(c *gin.Context) {
	token := c.Query("token")
	if token != "" && token != os.Getenv("TOKEN") {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

// Unverified reads the claims without looking at the signature.
func Unverified(c *gin.Context) {
	if _, _, err := jwt.NewParser().ParseUnverified(c.Query("token"), jwt.MapClaims{}); err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

// Late checks once the handler is done.
func Late(c *gin.Context) {
	c.Next()
	if c.GetHeader("X-Token") != os.Getenv("TOKEN") {
		c.AbortWithStatus(401)
	}
}

func main() {
	r := gin.New()
	r.Use(sessions.Sessions("app", nil))
	r.GET("/loaded", feed)
	r.GET("/noabort", NoAbort, feed)
	r.GET("/session", SessionUser, feed)
	r.GET("/sent", WhenSent, feed)
	r.GET("/unverified", Unverified, feed)
	r.GET("/late", Late, feed)
	r.Run()
}
