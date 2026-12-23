package main

import (
	"database/sql"
	"net/http"
	"os"
	"strings"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/golang-jwt/jwt/v5"
)

type Command struct {
	Action string `json:"action"`
	Order  string `json:"order"`
}

type Server struct{ db *sql.DB }

func keyFunc(t *jwt.Token) (interface{}, error) { return []byte(os.Getenv("KEY")), nil }

func requireToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		token, err := jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return []byte(os.Getenv("KEY")), nil })
		if err != nil || !token.Valid {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// logOnly parses the token for the log and lets everyone through.
func logOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := jwt.Parse(r.Header.Get("Authorization"), keyFunc); err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) orders(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.CloseNow()
	for {
		var cmd Command
		if err := wsjson.Read(r.Context(), conn, &cmd); err != nil {
			return
		}
		s.db.Exec("UPDATE orders SET state = $1 WHERE id = $2", cmd.Action, cmd.Order)
		wsjson.Write(r.Context(), conn, cmd)
	}
}

func (s *Server) relay(w http.ResponseWriter, r *http.Request) {
	conn, _ := websocket.Accept(w, r, nil)
	up, _, _ := websocket.Dial(r.Context(), "wss://prices.internal/stream", nil)
	up.Write(r.Context(), websocket.MessageText, []byte("subscribe"))
	conn.Write(r.Context(), websocket.MessageText, []byte("ready"))
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session_token")
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	_ = cookie
	conn, _ := websocket.Accept(w, r, nil)
	defer conn.CloseNow()
}

func (s *Server) lookup(token string) (string, error) {
	var id string
	err := s.db.QueryRow("SELECT user_id FROM sessions WHERE token = $1", token).Scan(&id)
	return id, err
}

func (s *Server) mine(w http.ResponseWriter, r *http.Request) {
	user, err := s.lookup(r.URL.Query().Get("token"))
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	conn, _ := websocket.Accept(w, r, nil)
	wsjson.Write(r.Context(), conn, user)
}

func main() {
	db, _ := sql.Open("postgres", os.Getenv("DB"))
	s := &Server{db: db}
	mux := http.NewServeMux()
	mux.Handle("GET /ws/orders", requireToken(http.HandlerFunc(s.orders)))
	mux.Handle("GET /ws/logged", logOnly(http.HandlerFunc(s.orders)))
	mux.HandleFunc("/ws/relay", s.relay)
	mux.HandleFunc("/ws/session", s.session)
	mux.HandleFunc("/ws/mine", s.mine)
	http.ListenAndServe(":8080", mux)
}
