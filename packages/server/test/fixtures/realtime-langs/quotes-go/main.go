package main

import (
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{}

type Subscribe struct {
	Symbol string `json:"symbol"`
	Depth  int    `json:"depth"`
}

type Quote struct {
	Symbol string  `json:"symbol"`
	Price  float64 `json:"price"`
}

func serveQuotes(c *gin.Context) {
	stream(c.Writer, c.Request)
}

func stream(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	for {
		var msg Subscribe
		if err := conn.ReadJSON(&msg); err != nil {
			return
		}
		http.Get("http://pricing/api/prices")
		var q Quote
		conn.WriteJSON(q)
	}
}

func accountFeed(c *gin.Context) {
	conn, _ := upgrader.Upgrade(c.Writer, c.Request, nil)
	conn.WriteMessage(websocket.TextMessage, []byte("ready"))
}

func AuthRequired(c *gin.Context) {
	if c.GetHeader("Authorization") != "Bearer "+os.Getenv("TOKEN") {
		c.AbortWithStatus(401)
	}
}

// TokenPresent only looks whether something was sent.
func TokenPresent(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(401)
	}
}

func list(c *gin.Context) { c.JSON(200, nil) }

func main() {
	r := gin.Default()
	r.GET("/symbols", list)
	r.GET("/ws/quotes", serveQuotes)
	r.GET("/ws/accounts/:id", AuthRequired, accountFeed)
	r.GET("/ws/present", TokenPresent, accountFeed)
	r.Run(":8080")
}
