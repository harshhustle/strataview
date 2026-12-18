package tokens

import (
	"os"

	"github.com/golang-jwt/jwt/v5"
)

func Issue(subject string) (string, error) {
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": subject})
	return t.SignedString([]byte(os.Getenv("JWT_SECRET")))
}
