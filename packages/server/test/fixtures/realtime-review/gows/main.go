package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"
)

type Billing struct{}

func (b *Billing) Upgrade(w http.ResponseWriter, id string) error { return nil }

type H struct {
	billing  *Billing
	upgrader websocket.Upgrader
}

func (h *H) UpgradePlan(w http.ResponseWriter, r *http.Request) {
	h.billing.Upgrade(w, r.URL.Query().Get("id"))
}

func (h *H) Live(w http.ResponseWriter, r *http.Request) {
	conn, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
}

func (h *H) Old(rw http.ResponseWriter, req *http.Request) {
	conn, _ := websocket.Upgrade(rw, req, nil, 1024, 1024)
	defer conn.Close()
}

func main() {
	h := &H{billing: &Billing{}}
	r := chi.NewRouter()
	r.Get("/plans/upgrade", h.UpgradePlan)
	r.Get("/live", h.Live)
	r.Get("/old", h.Old)
	http.ListenAndServe(":8080", r)
}
