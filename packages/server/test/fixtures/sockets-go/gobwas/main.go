package main

import (
	"encoding/json"
	"net/http"
	"os"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
)

type Ping struct {
	Seq int `json:"seq"`
}

func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/open" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("X-Api-Key") != os.Getenv("API_KEY") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func live(w http.ResponseWriter, r *http.Request) {
	conn, _, _, err := ws.UpgradeHTTP(r, w)
	if err != nil {
		return
	}
	go func() {
		defer conn.Close()
		for {
			raw, op, err := wsutil.ReadClientData(conn)
			if err != nil {
				return
			}
			var p Ping
			json.Unmarshal(raw, &p)
			http.Get("http://clock/api/time")
			wsutil.WriteServerMessage(conn, op, raw)
		}
	}()
}

func open(w http.ResponseWriter, r *http.Request) {
	up := ws.HTTPUpgrader{}
	conn, _, _, _ := up.Upgrade(r, w)
	defer conn.Close()
}

func main() {
	http.HandleFunc("/live", live)
	http.HandleFunc("/open", open)
	http.ListenAndServe(":8080", guard(http.DefaultServeMux))
}
