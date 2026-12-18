package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"crypto/rsa"
	"os"
)

func LegacyEncrypt(data []byte) ([]byte, error) {
	block, err := des.NewCipher([]byte("8bytekey")) // expect: R15, R21
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	block.Encrypt(out, data)
	return out, nil
}

func EncryptRecord(data []byte) ([]byte, error) {
	block, err := aes.NewCipher([]byte(os.Getenv("RECORD_KEY"))) // expect: R15
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aes.BlockSize)
	out := make([]byte, len(data))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, data)
	return out, nil
}

func SigningKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 1024) // expect: R16
}
