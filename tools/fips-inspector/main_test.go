package main

import (
	"crypto/tls"
	"os"
	"testing"
)

func TestApprovedCryptoSelfTestsPass(t *testing.T) {
	for _, res := range []cryptoTestResult{testSHA256(), testAES256GCMRandomNonce(), testECDSAP384(), testMLKEM768(), testMLKEM1024()} {
		if !res.Executed {
			t.Errorf("expected FIPS-approved algorithm %s to succeed, got: %s", res.Name, res.Detail)
		}
		if !res.FIPSAllowed {
			t.Errorf("expected %s to be marked FIPSAllowed=true", res.Name)
		}
	}
}

func TestFIPSApprovedCipherListExcludesChaCha20(t *testing.T) {
	if fipsApprovedCiphers[tls.TLS_CHACHA20_POLY1305_SHA256] {
		t.Fatal("ChaCha20-Poly1305 must not be marked FIPS-approved")
	}
	if !fipsApprovedCiphers[tls.TLS_AES_256_GCM_SHA384] {
		t.Fatal("TLS_AES_256_GCM_SHA384 must be marked FIPS-approved")
	}
	if !fipsApprovedCiphers[tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384] {
		t.Fatal("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 must be marked FIPS-approved")
	}
}

func TestBinaryCheckOnSelf(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}
	if err := runBinaryCheck(exe); err != nil {
		t.Fatalf("runBinaryCheck on test binary failed: %v", err)
	}
}
