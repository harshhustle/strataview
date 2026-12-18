package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"example.com/accounts/internal/service"
)

type AccountHandler struct {
	Svc service.Accounts
}

type registerRequest struct {
	Email    string `json:"email" binding:"required,email"`
	Password string `json:"password" binding:"required,min=12"`
}

func (h *AccountHandler) Register(rg *gin.RouterGroup) {
	rg.POST("/register", h.register)
	rg.POST("/login", h.login)
	rg.GET("/accounts/:id", h.show)
}

func (h *AccountHandler) register(c *gin.Context) {
	var req registerRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	id, _ := h.Svc.Register(c, req.Email, req.Password)
	c.JSON(http.StatusCreated, gin.H{"id": id})
}

func (h *AccountHandler) login(c *gin.Context) {
	email := c.PostForm("email")
	tok, _ := h.Svc.Login(c, email)
	c.JSON(http.StatusOK, gin.H{"token": tok})
}

func (h *AccountHandler) show(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"id": c.Param("id")})
}
