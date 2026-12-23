package main

import (
	"os"

	jwtware "github.com/gofiber/contrib/jwt"
	"github.com/gofiber/contrib/websocket"
	"github.com/gofiber/fiber/v2"
)

type Note struct {
	Text string `json:"text"`
}

func echo(c *websocket.Conn) {
	for {
		var n Note
		if err := c.ReadJSON(&n); err != nil {
			break
		}
		c.WriteJSON(n)
	}
}

func main() {
	app := fiber.New()
	// Turns away plain HTTP, not strangers.
	app.Use("/ws", func(c *fiber.Ctx) error {
		if websocket.IsWebSocketUpgrade(c) {
			c.Locals("allowed", true)
			return c.Next()
		}
		return fiber.ErrUpgradeRequired
	})
	app.Use("/private", jwtware.New(jwtware.Config{SigningKey: jwtware.SigningKey{Key: []byte(os.Getenv("KEY"))}}))
	app.Get("/ws/:room", websocket.New(func(c *websocket.Conn) {
		mt, msg, _ := c.ReadMessage()
		c.WriteMessage(mt, msg)
	}))
	app.Get("/private/echo", websocket.New(echo))
	app.Get("/privateer", websocket.New(echo))
	app.Get("/health", func(c *fiber.Ctx) error { return c.SendString("ok") })
	app.Listen(":3000")
}
