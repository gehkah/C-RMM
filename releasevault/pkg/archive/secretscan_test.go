package archive

import (
	"strings"
	"testing"
)

func TestScanBytesForSecrets(t *testing.T) {
	// Placeholders in docs must NOT trigger false positives
	doc := []byte("Use Bearer rvt_... or <YOUR_TOKEN> and -----BEGIN PRIVATE KEY----- in docs.\n")
	if got := ScanBytesForSecrets("README.md", doc); got != "" {
		t.Fatalf("expected clean result on documentation placeholder, got %q", got)
	}

	// Real 256-bit ReleaseVault token in script MUST be caught
	fakeLiveTok := "rvt_" + strings.Repeat("a1b2c3d4", 8)
	if got := ScanBytesForSecrets("deploy/push.ps1", []byte("$tok = '"+fakeLiveTok+"'\n")); got == "" {
		t.Fatal("expected live ReleaseVault token to be caught")
	}

	// Real PEM key block MUST be caught
	pemKey := "-----BEGIN OPENSSH PRIVATE KEY-----\n" + strings.Repeat("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=", 2) + "\n-----END OPENSSH PRIVATE KEY-----\n"
	if got := ScanBytesForSecrets("config/id_ed25519.txt", []byte(pemKey)); got == "" {
		t.Fatal("expected PEM private key to be caught")
	}

	// Unit test files themselves must be skipped
	if got := ScanBytesForSecrets("pkg/foo_test.go", []byte(fakeLiveTok)); got != "" {
		t.Fatalf("expected *_test.go to be skipped, got %q", got)
	}
}
