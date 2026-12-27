package security

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"golang.org/x/crypto/bcrypt"

	"github.com/agberohq/agbero/internal/core/def"
)

// Password handles password and hash generation
type Password struct{}

// NewPassword creates a new password generator
func NewPassword() *Password {
	return &Password{}
}

// Dummy returns a dummy bcrypt hash for timing attack resistance
func (g *Password) Dummy() []byte {
	hash, _ := bcrypt.GenerateFromPassword([]byte(def.DummyPassword), bcrypt.DefaultCost)
	return hash
}

// Generate creates a cryptographically secure random password
// of the specified length (default 32 if length <= 0)
func (g *Password) Generate(length int) (string, error) {
	if length <= 0 {
		length = 32
	}
	// Base64 expands by 4/3, so allocate enough source bytes for the
	// requested output length instead of slicing a fixed 32-byte buffer.
	rawLen := (length*3 + 3) / 4
	if rawLen < 1 {
		rawLen = 1
	}
	b := make([]byte, rawLen)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("random generation failed: %w", err)
	}
	encoded := base64.URLEncoding.EncodeToString(b)
	if len(encoded) < length {
		return "", fmt.Errorf("random generation produced a short value")
	}
	return encoded[:length], nil
}

// Hash generates a bcrypt hash from a plaintext password
func (g *Password) Hash(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("failed to hash password: %w", err)
	}
	return string(hash), nil
}

// HashWithCost generates a bcrypt hash with custom cost
func (g *Password) HashWithCost(password string, cost int) (string, error) {
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		cost = bcrypt.DefaultCost
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	if err != nil {
		return "", fmt.Errorf("failed to hash password: %w", err)
	}
	return string(hash), nil
}

// It returns the JTI string or an error if random generation fails.
func (g *Password) JTI() (string, error) {
	jtiBytes, err := g.Random(16)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(jtiBytes), nil
}

// Make creates a random password and returns both the plaintext and its hash
func (g *Password) Make(length int) (password, hash string, err error) {
	password, err = g.Generate(length)
	if err != nil {
		return "", "", err
	}
	hash, err = g.Hash(password)
	if err != nil {
		return "", "", err
	}
	return password, hash, nil
}

func (g *Password) Random(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("random generation failed: %w", err)
	}
	return b, err
}

// Verify compares a plaintext password against a bcrypt hash
func (g *Password) Verify(password, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}
