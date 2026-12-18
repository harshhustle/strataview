package main

import (
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

type reserveReq struct {
	SKU string `json:"sku" validate:"required"`
}

func main() {
	e := echo.New()
	api := e.Group("/api", middleware.KeyAuth(validateKey))
	api.POST("/reserve", reserve)
	e.GET("/ping", func(c echo.Context) error { return nil })
	e.Start(":8080")
}

func reserve(c echo.Context) error {
	var req reserveReq
	if err := c.Bind(&req); err != nil {
		return err
	}
	return nil
}

func validateKey(key string, c echo.Context) (bool, error) { return true, nil }
