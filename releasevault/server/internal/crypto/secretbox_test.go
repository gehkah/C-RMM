package crypto_test

import (
	"testing"

	"github.com/releasevault/releasevault/server/internal/crypto"
)

func TestSecretBoxEncryptDecryptAndFallback(t *testing.T) {
	dir := t.TempDir()
	box1, created, err := crypto.LoadOrCreate("", dir)
	if err != nil {
		t.Fatalf("LoadOrCreate initial: %v", err)
	}
	if !created {
		t.Fatalf("expected master key file to be created on first run")
	}

	// Reloading from same dir must reuse the generated key
	box2, created2, err := crypto.LoadOrCreate("", dir)
	if err != nil {
		t.Fatalf("LoadOrCreate reload: %v", err)
	}
	if created2 {
		t.Fatalf("expected existing master key file to be reused")
	}

	orig := "-----BEGIN OPENSSH PRIVATE KEY-----\nsuper-secret-key\n-----END OPENSSH PRIVATE KEY-----"
	enc, err := box1.Encrypt(orig)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if !crypto.IsEncrypted(enc) || enc == orig {
		t.Fatalf("expected encrypted value with prefix, got %q", enc)
	}

	dec, err := box2.Decrypt(enc)
	if err != nil {
		t.Fatalf("Decrypt with reloaded box: %v", err)
	}
	if dec != orig {
		t.Fatalf("decrypted mismatch: got %q, want %q", dec, orig)
	}

	// Wrong key must fail authentication
	wrongBox, err := crypto.NewFromSecret("wrong-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongBox.Decrypt(enc); err == nil {
		t.Fatalf("expected decryption with wrong key to fail")
	}

	// Legacy plaintext compatibility
	plain, err := box1.Decrypt("ghp_legacyPlainToken")
	if err != nil || plain != "ghp_legacyPlainToken" {
		t.Fatalf("expected legacy plaintext passthrough, got %q (err=%v)", plain, err)
	}
}
