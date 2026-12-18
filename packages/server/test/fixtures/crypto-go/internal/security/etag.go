package security

import (
	"crypto/sha1"
	"fmt"
)

func ETag(body []byte) string {
	return fmt.Sprintf("%x", sha1.Sum(body))
}
