package security

import (
	"os"

	"github.com/golang-jwt/jwt/v5"
)

func Issue(sub string) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": sub}).SignedString([]byte("hardcoded-jwt-secret")) // expect: R21
}

func Verify(s string) (*jwt.Token, error) {
	return jwt.Parse(s, func(t *jwt.Token) (interface{}, error) { // expect: R18
		return []byte(os.Getenv("JWT_SECRET")), nil
	})
}

func VerifyStrict(s string) (*jwt.Token, error) {
	return jwt.Parse(s, func(t *jwt.Token) (interface{}, error) {
		return []byte(os.Getenv("JWT_SECRET")), nil
	}, jwt.WithValidMethods([]string{"HS256"}))
}

func Peek(s string) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser().ParseUnverified(s, claims) // expect: R18
	return claims, err
}
