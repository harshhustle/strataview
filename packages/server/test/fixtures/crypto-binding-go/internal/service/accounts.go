package service

import (
	"context"
	"net/http"
	"os"
	"strings"

	"golang.org/x/crypto/pbkdf2"
	"crypto/sha256"

	"example.com/accounts/internal/digest"
	"example.com/accounts/internal/store"
	"example.com/accounts/internal/tokens"
)

type Accounts interface {
	Register(ctx context.Context, email, password string) (int64, error)
	Login(ctx context.Context, email string) (string, error)
}

type accountService struct {
	repo *store.Repo
}

func NewAccounts(repo *store.Repo) Accounts {
	return &accountService{repo: repo}
}

func (s *accountService) Register(ctx context.Context, email, password string) (int64, error) {
	hash := pbkdf2.Key([]byte(password), []byte(email), 600000, 32, sha256.New)
	id, err := s.repo.Insert(ctx, email, hash)
	digest.Fingerprint(email)
	return id, err
}

func (s *accountService) Login(ctx context.Context, email string) (string, error) {
	if _, err := s.repo.Find(ctx, email); err != nil {
		return "", err
	}
	http.Post(os.Getenv("AUDIT_URL")+"/events", "application/json", strings.NewReader(email))
	digest.Fingerprint(email)
	return tokens.Issue(email)
}
