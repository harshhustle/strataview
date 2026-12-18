package main

import (
	"github.com/gin-gonic/gin"

	"example.com/accounts/internal/handlers"
	"example.com/accounts/internal/service"
	"example.com/accounts/internal/store"
)

func main() {
	r := gin.Default()
	repo := store.New()
	h := &handlers.AccountHandler{Svc: service.NewAccounts(repo)}
	api := r.Group("/api")
	h.Register(api)
	r.Run(":8080")
}
