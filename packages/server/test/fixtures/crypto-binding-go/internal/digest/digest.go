package digest

import (
	"crypto/sha256"
	"encoding/hex"
)

func Fingerprint(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
