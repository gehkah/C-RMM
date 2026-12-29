package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const Prefix = "enc:v1:"

// SecretBox encrypts and decrypts sensitive database fields using AES-256-GCM.
type SecretBox struct {
	aead cipher.AEAD
}

// New creates a SecretBox from a raw 32-byte key.
func New(key []byte) (*SecretBox, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("invalid AES-256 key length: got %d, want 32", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &SecretBox{aead: aead}, nil
}

// NewFromSecret derives or decodes a 32-byte key from a user-supplied secret string.
func NewFromSecret(secret string) (*SecretBox, error) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return nil, errors.New("secret key must not be empty")
	}
	if len(secret) == 64 {
		if raw, err := hex.DecodeString(secret); err == nil && len(raw) == 32 {
			return New(raw)
		}
	}
	sum := sha256.Sum256([]byte("releasevault-secretbox-v1:" + secret))
	return New(sum[:])
}

// LoadOrCreate loads RV_SECRET_KEY if provided, otherwise reads or generates a
// local master key file (.master.key with 0600 permissions) inside dataDir.
// Returns (box, generatedNewFile, error).
func LoadOrCreate(envSecret, dataDir string) (*SecretBox, bool, error) {
	if strings.TrimSpace(envSecret) != "" {
		box, err := NewFromSecret(envSecret)
		return box, false, err
	}

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, false, fmt.Errorf("create data dir for master key: %w", err)
	}
	keyPath := filepath.Join(dataDir, ".master.key")
	if data, err := os.ReadFile(keyPath); err == nil {
		trimmed := strings.TrimSpace(string(data))
		if trimmed != "" {
			box, err := NewFromSecret(trimmed)
			return box, false, err
		}
	}

	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, false, fmt.Errorf("generate master key: %w", err)
	}
	hexKey := hex.EncodeToString(raw)
	tmpPath := keyPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(hexKey+"\n"), 0o600); err != nil {
		return nil, false, fmt.Errorf("write master key: %w", err)
	}
	if err := os.Rename(tmpPath, keyPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, false, fmt.Errorf("activate master key: %w", err)
	}
	box, err := New(raw)
	return box, true, err
}

// IsEncrypted reports whether val carries the ReleaseVault encryption prefix.
func IsEncrypted(val string) bool {
	return strings.HasPrefix(val, Prefix)
}

// Encrypt seals plaintext using AES-256-GCM with a random nonce.
// Empty strings remain empty; already encrypted values are returned unchanged.
func (b *SecretBox) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if IsEncrypted(plaintext) {
		return plaintext, nil
	}
	if b == nil {
		return "", errors.New("secretbox is nil")
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := b.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return Prefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// Decrypt opens an AES-256-GCM value. Legacy unprefixed plaintext values are
// returned as-is so pre-migration rows remain readable.
func (b *SecretBox) Decrypt(stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if !IsEncrypted(stored) {
		return stored, nil
	}
	if b == nil {
		return "", errors.New("secretbox is nil")
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(stored, Prefix))
	if err != nil {
		return "", fmt.Errorf("decode encrypted secret: %w", err)
	}
	ns := b.aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("encrypted secret too short")
	}
	plain, err := b.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", fmt.Errorf("decrypt secret failed (wrong RV_SECRET_KEY?): %w", err)
	}
	return string(plain), nil
}
