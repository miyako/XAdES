package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

const invoice = `<Invoice xmlns="urn:test"><Id>INV-1</Id><Amount>100.00</Amount></Invoice>`

func makeRSAIdentity(t *testing.T, dir string) (*rsa.PrivateKey, string, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "XAdES Go Test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	p12, err := pkcs12.Encode(rand.Reader, key, cert, []*x509.Certificate{cert}, "test-password")
	if err != nil {
		t.Fatal(err)
	}
	p12Path := filepath.Join(dir, "signer.p12")
	if err := os.WriteFile(p12Path, p12, 0o600); err != nil {
		t.Fatal(err)
	}
	return key, certPath, p12Path
}

func writeInvoice(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "invoice.xml")
	if err := os.WriteFile(path, []byte(invoice), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func withStdin(t *testing.T, text string, fn func()) {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(text); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	previous := os.Stdin
	os.Stdin = file
	defer func() { os.Stdin = previous; file.Close() }()
	fn()
}

func TestSignVerifyAndTamper(t *testing.T) {
	dir := t.TempDir()
	_, certPath, p12Path := makeRSAIdentity(t, dir)
	input := writeInvoice(t, dir)
	output := filepath.Join(dir, "signed.xml")
	withStdin(t, "test-password\n", func() {
		if _, err := run([]string{"sign", "--in", input, "--out", output,
			"--p12", p12Path, "--password-stdin", "--signing-time", "2024-01-15T10:30:00Z"}); err != nil {
			t.Fatal(err)
		}
	})
	result, err := run([]string{"verify", "--in", output, "--roots", certPath})
	if err != nil {
		t.Fatal(err)
	}
	if result["verdict"] != "valid" {
		t.Fatalf("expected valid verdict, got %v", result)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	tampered := filepath.Join(dir, "tampered.xml")
	if err := os.WriteFile(tampered, []byte(replaceOnce(string(raw), "100.00", "1000.00")), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err = run([]string{"verify", "--in", tampered, "--roots", certPath})
	if err != nil {
		t.Fatal(err)
	}
	if result["verdict"] != "invalid" {
		t.Fatalf("expected invalid verdict, got %v", result)
	}
	result, err = run([]string{"verify", "--in", output})
	if err != nil {
		t.Fatal(err)
	}
	if result["verdict"] != "unverified" {
		t.Fatalf("expected unverified verdict, got %v", result)
	}
}

func TestSignRefusesOverwriteAndResign(t *testing.T) {
	dir := t.TempDir()
	_, _, p12Path := makeRSAIdentity(t, dir)
	input := writeInvoice(t, dir)
	output := filepath.Join(dir, "signed.xml")
	withStdin(t, "test-password\n", func() {
		if _, err := run([]string{"sign", "--in", input, "--out", output,
			"--p12", p12Path, "--password-stdin"}); err != nil {
			t.Fatal(err)
		}
	})
	withStdin(t, "test-password\n", func() {
		if _, err := run([]string{"sign", "--in", input, "--out", output,
			"--p12", p12Path, "--password-stdin"}); err == nil {
			t.Fatal("expected output_exists")
		} else if code(err) != "output_exists" {
			t.Fatalf("unexpected error %v", err)
		}
	})
	resigned := filepath.Join(dir, "resigned.xml")
	withStdin(t, "test-password\n", func() {
		if _, err := run([]string{"sign", "--in", output, "--out", resigned,
			"--p12", p12Path, "--password-stdin"}); err == nil {
			t.Fatal("expected already_signed")
		} else if code(err) != "already_signed" {
			t.Fatalf("unexpected error %v", err)
		}
	})
}

func TestPrepareFinalizeExternalKey(t *testing.T) {
	dir := t.TempDir()
	key, certPath, _ := makeRSAIdentity(t, dir)
	input := writeInvoice(t, dir)
	prepared := filepath.Join(dir, "prepared.xml")
	result, err := run([]string{"prepare", "--in", input, "--out", prepared,
		"--cert", certPath, "--signing-time", "2024-01-15T10:30:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if result["digestAlgorithm"] != "SHA-256" {
		t.Fatalf("unexpected digest algorithm %v", result["digestAlgorithm"])
	}
	digest, err := base64.StdEncoding.DecodeString(result["digest"].(string))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest)
	if err != nil {
		t.Fatal(err)
	}
	final := filepath.Join(dir, "final.xml")
	if _, err := run([]string{"finalize", "--in", prepared, "--out", final,
		"--signature", base64.StdEncoding.EncodeToString(signature)}); err != nil {
		t.Fatal(err)
	}
	verified, err := run([]string{"verify", "--in", final, "--roots", certPath})
	if err != nil {
		t.Fatal(err)
	}
	if verified["verdict"] != "valid" {
		t.Fatalf("expected valid verdict, got %v", verified)
	}
	bad := filepath.Join(dir, "bad.xml")
	corrupt := append([]byte(nil), signature...)
	corrupt[0] ^= 0xff
	if _, err := run([]string{"finalize", "--in", prepared, "--out", bad,
		"--signature", base64.StdEncoding.EncodeToString(corrupt)}); err == nil {
		t.Fatal("expected signature_mismatch")
	} else if code(err) != "signature_mismatch" {
		t.Fatalf("unexpected error %v", err)
	}
}

func replaceOnce(text, old, new string) string {
	for i := 0; i+len(old) <= len(text); i++ {
		if text[i:i+len(old)] == old {
			return text[:i] + new + text[i+len(old):]
		}
	}
	return text
}

func code(err error) string {
	if failure, ok := err.(fail); ok {
		return failure.code
	}
	return ""
}
