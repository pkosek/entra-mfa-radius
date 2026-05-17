package main

import (
	"crypto"
	"crypto/x509"
	"fmt"

	"software.sslmate.com/src/go-pkcs12"
)

// decodePFX decodes a PFX/PKCS12 file and returns the private key and certificate.
func decodePFX(data []byte, password string) (crypto.PrivateKey, *x509.Certificate, error) {
	privateKey, cert, err := pkcs12.Decode(data, password)
	if err != nil {
		return nil, nil, fmt.Errorf("pkcs12 decode: %w", err)
	}
	return privateKey, cert, nil
}
