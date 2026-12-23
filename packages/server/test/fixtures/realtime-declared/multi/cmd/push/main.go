package main

import (
	"net/http"

	"example.com/multi/internal/hub"
)

func main() {
	http.HandleFunc("/push", hub.Serve)
	http.ListenAndServe(":9000", nil)
}
