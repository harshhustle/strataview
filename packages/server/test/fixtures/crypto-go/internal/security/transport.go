package security

import (
	"crypto/tls"
	"net/http"
)

func PartnerClient() *http.Client {
	cfg := &tls.Config{
		InsecureSkipVerify: true, // expect: R19
		MinVersion:         tls.VersionTLS10, // expect: R19
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}
