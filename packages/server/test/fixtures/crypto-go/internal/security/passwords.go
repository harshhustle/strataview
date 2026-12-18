package security

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/pbkdf2"
)

func HashPassword(password string) string {
	sum := md5.Sum([]byte(password)) // expect: R15
	return hex.EncodeToString(sum[:])
}

func DerivePasswordKey(password string, salt []byte) []byte {
	return pbkdf2.Key([]byte(password), salt, 10000, 32, sha256.New) // expect: R17
}

func BcryptPassword(password string) ([]byte, error) {
	return bcrypt.GenerateFromPassword([]byte(password), 8) // expect: R17
}
