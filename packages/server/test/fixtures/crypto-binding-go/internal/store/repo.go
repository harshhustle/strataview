package store

import (
	"context"
	"database/sql"
	"os"

	_ "github.com/lib/pq"
)

type Repo struct {
	db *sql.DB
}

func New() *Repo {
	db, _ := sql.Open("postgres", os.Getenv("DATABASE_URL"))
	return &Repo{db: db}
}

func (r *Repo) Insert(ctx context.Context, email string, hash []byte) (int64, error) {
	var id int64
	err := r.db.QueryRowContext(ctx, "INSERT INTO accounts (email, password_hash) VALUES ($1, $2) RETURNING id", email, hash).Scan(&id)
	return id, err
}

func (r *Repo) Find(ctx context.Context, email string) (int64, error) {
	var id int64
	err := r.db.QueryRowContext(ctx, "SELECT id FROM accounts WHERE email = $1", email).Scan(&id)
	return id, err
}
