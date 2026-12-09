package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

func serial() (*big.Int, error) {
	value, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	return value.Add(value, big.NewInt(1)), nil
}

func authority(now time.Time, name string) (*ecdsa.PrivateKey, *x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	number, err := serial()
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{SerialNumber: number, Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	return key, certificate, err
}

func makeIdentity(now time.Time) (map[string][]byte, map[string]any, error) {
	caKey, ca, err := authority(now, "Quantum-Net disposable pilot CA")
	if err != nil {
		return nil, nil, err
	}
	_, wrongCA, err := authority(now, "Quantum-Net disposable unrelated CA")
	if err != nil {
		return nil, nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	number, err := serial()
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{SerialNumber: number, Subject: pkix.Name{CommonName: "server.pilot.invalid"}, DNSNames: []string{"server.pilot.invalid"},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	for _, certificate := range []*x509.Certificate{ca, wrongCA, leaf} {
		key, ok := certificate.PublicKey.(*ecdsa.PublicKey)
		if !ok || key.Curve.Params().Name != "P-256" || certificate.SignatureAlgorithm != x509.ECDSAWithSHA256 || !certificate.NotBefore.Equal(now.Add(-5*time.Minute).Truncate(time.Second)) {
			return nil, nil, errors.New("serialized identity does not match the classical certificate recipe")
		}
	}
	if !ca.IsCA || !wrongCA.IsCA || leaf.IsCA || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "server.pilot.invalid" || !leaf.NotAfter.Equal(now.Add(24*time.Hour).Truncate(time.Second)) || !ca.NotAfter.Equal(now.Add(48*time.Hour).Truncate(time.Second)) || !wrongCA.NotAfter.Equal(ca.NotAfter) {
		return nil, nil, errors.New("serialized identity validity or purpose does not match the recipe")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if err = leaf.CheckSignatureFrom(ca); err != nil {
		return nil, nil, err
	}
	options := x509.VerifyOptions{Roots: roots, DNSName: "server.pilot.invalid", CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if _, err = leaf.Verify(options); err != nil {
		return nil, nil, err
	}
	options.DNSName = "wrong.pilot.invalid"
	if _, err = leaf.Verify(options); err == nil {
		return nil, nil, errors.New("DNS rejection control unexpectedly succeeded")
	}
	options.DNSName = "server.pilot.invalid"
	options.Roots = x509.NewCertPool()
	options.Roots.AddCert(wrongCA)
	if _, err = leaf.Verify(options); err == nil {
		return nil, nil, errors.New("CA rejection control unexpectedly succeeded")
	}
	private, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return nil, nil, err
	}
	files := map[string][]byte{
		"ca.pem":       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}),
		"wrong-ca.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wrongCA.Raw}),
		"leaf.pem":     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}),
		"leaf.key":     pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}),
	}
	fingerprints := map[string]string{}
	for name, certificate := range map[string]*x509.Certificate{"ca": ca, "wrong_ca": wrongCA, "leaf": leaf} {
		sum := sha256.Sum256(certificate.Raw)
		fingerprints[name] = hex.EncodeToString(sum[:])
	}
	metadata := map[string]any{"schema": "quantum-net.tls-trust/v1", "server_name": "server.pilot.invalid", "authentication": "classical-ecdsa-p256",
		"generated_at": now.Format(time.RFC3339Nano), "not_before": leaf.NotBefore.Format(time.RFC3339), "leaf_not_after": leaf.NotAfter.Format(time.RFC3339),
		"ca_not_after": ca.NotAfter.Format(time.RFC3339), "fingerprints": fingerprints, "chain_verified": true, "name_verified": true, "leaf_signature_verified": true,
		"eku": "serverAuth", "wrong_ca_rejected": true, "wrong_name_rejected": true, "clock_source": "system wall clock; compare with runner before use"}
	return files, metadata, nil
}

func run(destination string) error {
	now := time.Now().UTC()
	files, metadata, err := makeIdentity(now)
	if err != nil {
		return err
	}
	if err = os.Mkdir(destination, 0700); err != nil {
		return err
	}
	complete := false
	defer func() {
		if !complete {
			for name := range files {
				os.Remove(filepath.Join(destination, name))
			}
			os.Remove(destination)
		}
	}()
	for name, data := range files {
		file, err := os.OpenFile(filepath.Join(destination, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, writeError := file.Write(data)
		closeError := file.Close()
		if writeError != nil {
			return writeError
		}
		if closeError != nil {
			return closeError
		}
	}
	if err = json.NewEncoder(os.Stdout).Encode(metadata); err != nil {
		return err
	}
	complete = true
	return nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "expected a new private output directory")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "disposable identity setup failed:", err)
		os.Exit(2)
	}
}
