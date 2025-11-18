package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// PKCEChallenge represents a PKCE code verifier and challenge pair
type PKCEChallenge struct {
	Verifier  string
	Challenge string
	Method    string
}

// GeneratePKCEChallenge creates a PKCE code verifier and challenge using S256 method
// as required by the MCP Authorization Specification.
func GeneratePKCEChallenge() (*PKCEChallenge, error) {
	// Generate 128-character code verifier for maximum entropy
	// Must use characters from: [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"
	verifier, err := generateCodeVerifier(128)
	if err != nil {
		return nil, fmt.Errorf("failed to generate code verifier: %w", err)
	}

	// Generate S256 challenge (SHA-256 hash, base64url-encoded)
	challenge := generateS256Challenge(verifier)

	return &PKCEChallenge{
		Verifier:  verifier,
		Challenge: challenge,
		Method:    "S256",
	}, nil
}

// generateCodeVerifier creates a cryptographically random code verifier
// of the specified length using the allowed character set
func generateCodeVerifier(length int) (string, error) {
	const charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"

	// Generate random bytes
	randomBytes := make([]byte, length)
	if _, err := rand.Read(randomBytes); err != nil {
		return "", err
	}

	// Convert to allowed character set
	verifier := make([]byte, length)
	for i := 0; i < length; i++ {
		verifier[i] = charset[int(randomBytes[i])%len(charset)]
	}

	return string(verifier), nil
}

// generateS256Challenge creates a code challenge from a verifier using SHA-256
func generateS256Challenge(verifier string) string {
	hash := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}
