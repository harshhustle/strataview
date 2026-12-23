package main

import (
	"errors"
	"net/http"
	"os"

	"golang.org/x/net/websocket"
)

type Order struct {
	Item string `json:"item"`
}

func echo(ws *websocket.Conn) {
	for {
		var o Order
		if err := websocket.JSON.Receive(ws, &o); err != nil {
			return
		}
		websocket.JSON.Send(ws, o)
	}
}

func checkKey(config *websocket.Config, req *http.Request) error {
	if req.URL.Query().Get("key_token") != os.Getenv("KEY") {
		return errors.New("forbidden")
	}
	return nil
}

func checkOrigin(config *websocket.Config, req *http.Request) error {
	if req.Header.Get("Origin") != os.Getenv("ORIGIN") {
		return errors.New("forbidden")
	}
	return nil
}

func inner(w http.ResponseWriter, r *http.Request) {
	if _, pass, ok := r.BasicAuth(); !ok || pass != os.Getenv("PASS") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	websocket.Handler(echo).ServeHTTP(w, r)
}

func main() {
	http.Handle("/echo", websocket.Handler(echo))
	http.Handle("/key", websocket.Server{Handler: echo, Handshake: checkKey})
	http.Handle("/origin", &websocket.Server{Handler: websocket.Handler(echo), Handshake: checkOrigin})
	http.HandleFunc("/inner", inner)
	http.ListenAndServe(":8080", nil)
}
