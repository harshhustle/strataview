package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

func main() {
	r := chi.NewRouter()
	r.Get("/healthz", health)
	r.Route("/api/invoices", func(r chi.Router) {
		r.Use(RequireJWT)
		r.Get("/{id}", getInvoice)
		r.With(RequireRole("admin")).Delete("/{id}", deleteInvoice)
	})
	http.ListenAndServe(":8080", r)
}

func health(w http.ResponseWriter, r *http.Request) {}

func getInvoice(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	_ = id
}

func deleteInvoice(w http.ResponseWriter, r *http.Request) {}

func RequireJWT(next http.Handler) http.Handler             { return next }
func RequireRole(role string) func(http.Handler) http.Handler { return func(h http.Handler) http.Handler { return h } }
