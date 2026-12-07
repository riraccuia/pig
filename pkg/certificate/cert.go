// Copyright 2026 Riccardo Raccuia
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package certificate

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math"
	"math/big"
	"time"
)

var (
	DefaultKeyType = KeyTypeMLDSA
	RSAKeySize     = 3072
	MLDSAKeyParams = mldsa.MLDSA87()
)

type KeyType string

const (
	KeyTypeRSA   KeyType = "rsa"
	KeyTypeMLDSA KeyType = "mldsa"
)

type PrivateKey interface {
	Public() crypto.PublicKey
	Equal(x crypto.PrivateKey) bool
}

func GenerateCertificate() (*tls.Certificate, error) {
	return generateCertificate(DefaultKeyType)
}

func generateCertificate(keyType KeyType) (*tls.Certificate, error) {
	switch keyType {
	case KeyTypeRSA:
		return GenerateRSACertificate()
	case KeyTypeMLDSA:
		return GenerateMLDSACertificate()
	}
	return nil, fmt.Errorf("invalid key type: %s", keyType)
}

func GenerateRSACertificate() (*tls.Certificate, error) {
	priv, err := rsa.GenerateKey(rand.Reader, RSAKeySize)
	if err != nil {
		return nil, err
	}

	return GenerateCertificateWithPrivateKey(priv)
}

func GenerateMLDSACertificate() (*tls.Certificate, error) {
	priv, err := mldsa.GenerateKey(MLDSAKeyParams)
	if err != nil {
		return nil, err
	}

	return GenerateCertificateWithPrivateKey(priv)
}

func GenerateCertificateWithPrivateKey(key PrivateKey) (*tls.Certificate, error) {
	// generate a random serial number
	serialNumber, err := rand.Int(rand.Reader, big.NewInt(math.MaxInt64))
	if err != nil {
		return nil, err
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"Pig"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, key.Public(), key)
	if err != nil {
		return nil, err
	}

	return &tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  key,
	}, nil
}

func LoadCertificate(certPath, keyPath string) (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}

	return &cert, nil
}
