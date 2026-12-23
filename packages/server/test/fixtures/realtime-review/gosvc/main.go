package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

type Billing struct{}

func (b *Billing) Upgrade(id string) error { return nil }

type H struct{ billing *Billing }

func (h *H) UpgradePlan(w http.ResponseWriter, r *http.Request) {
	h.billing.Upgrade(r.URL.Query().Get("id"))
}

func main() {
	h := &H{billing: &Billing{}}
	r := chi.NewRouter()
	r.Get("/plans/upgrade", h.UpgradePlan)
	http.HandleFunc("/legacy/upgrade", h.UpgradePlan)
	http.ListenAndServe(":8080", r)
}
