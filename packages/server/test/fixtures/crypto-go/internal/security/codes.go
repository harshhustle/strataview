package security

import (
	crand "crypto/rand"
	"encoding/base64"
	"math/rand"
)

const letters = "abcdefghijklmnopqrstuvwxyz0123456789"

func ResetToken() string {
	b := make([]byte, 24)
	for i := range b {
		b[i] = letters[rand.Intn(len(letters))] // expect: R20
	}
	return string(b)
}

func APIKey() string {
	b := make([]byte, 32)
	crand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func Jitter() int {
	return rand.Intn(100)
}
