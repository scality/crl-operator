/*
Copyright 2026 Scality.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
)

func TestExtractCACertAndKey(t *testing.T) {
	g := NewWithT(t)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	g.Expect(err).NotTo(HaveOccurred())

	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	g.Expect(err).NotTo(HaveOccurred())
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	g.Expect(err).NotTo(HaveOccurred())

	ecPEM := pemBlock("EC PRIVATE KEY", ecDER)
	// The OID of prime256v1, as written by "openssl ecparam -name prime256v1 -genkey"
	ecParamsPEM := pemBlock("EC PARAMETERS", []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07})

	tests := []struct {
		name    string
		signer  crypto.Signer
		keyPEM  []byte
		wantErr string
	}{
		{name: "EC key", signer: ecKey, keyPEM: ecPEM},
		{name: "EC key after an EC PARAMETERS block", signer: ecKey, keyPEM: append(ecParamsPEM, ecPEM...)},
		{name: "PKCS#8 key", signer: ecKey, keyPEM: pemBlock("PRIVATE KEY", pkcs8DER)},
		{
			name:   "PKCS#1 key",
			signer: rsaKey,
			keyPEM: pemBlock("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey)),
		},
		{
			name:    "EC PARAMETERS block without a key",
			signer:  ecKey,
			keyPEM:  ecParamsPEM,
			wantErr: "failed to decode CA private key PEM",
		},
		{name: "not PEM", signer: ecKey, keyPEM: []byte("not a key"), wantErr: "failed to decode CA private key PEM"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			r := &ManagedCRLReconciler{}

			cert, key, err := r.extractCACertAndKey(&corev1.Secret{Data: map[string][]byte{
				corev1.TLSCertKey:       selfSignedCA(g, tt.signer),
				corev1.TLSPrivateKeyKey: tt.keyPEM,
			}})
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				return
			}
			g.Expect(err).NotTo(HaveOccurred())

			crl, err := r.generateCRL(cert, key, nil, time.Hour, big.NewInt(1))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(crl.CheckSignatureFrom(cert)).To(Succeed())
		})
	}
}

func pemBlock(blockType string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
}

func selfSignedCA(g Gomega, key crypto.Signer) []byte {
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{1},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	g.Expect(err).NotTo(HaveOccurred())
	return pemBlock("CERTIFICATE", der)
}
