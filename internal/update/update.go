// Package update verifies and installs agent updates offered through
// the server's updates/check endpoint (API_CONTRACT.md §9.6).
//
// Rules: an update is installed ONLY when offered by that endpoint; the
// downloaded bytes must match the offered SHA-256; when a signature is
// present it must verify against the configured Ed25519 public key
// (update_pubkey.b64 in the config dir). A signature with no configured
// key is a refusal, not a warning: the agent will not install it.
package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// VerifySHA256 checks data against the expected lowercase hex digest.
func VerifySHA256(data []byte, expectedHex string) error {
	expectedHex = strings.ToLower(strings.TrimSpace(expectedHex))
	if expectedHex == "" {
		return fmt.Errorf("no SHA-256 digest was offered; refusing to install an unverifiable update")
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != expectedHex {
		return fmt.Errorf("SHA-256 mismatch: downloaded bytes do not match the offered digest")
	}
	return nil
}

// VerifySignature verifies a base64 Ed25519 signature over data with a
// base64-encoded 32-byte public key. Both inputs must be present.
func VerifySignature(data []byte, signatureB64, publicKeyB64 string) error {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signatureB64))
	if err != nil {
		return fmt.Errorf("signature is not valid base64: %w", err)
	}
	keyBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(publicKeyB64))
	if err != nil {
		return fmt.Errorf("public key is not valid base64: %w", err)
	}
	if len(keyBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("public key is %d bytes, expected %d", len(keyBytes), ed25519.PublicKeySize)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("signature is %d bytes, expected %d", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(ed25519.PublicKey(keyBytes), data, sig) {
		return fmt.Errorf("signature verification failed")
	}
	return nil
}

// LoadPublicKey reads the configured Ed25519 public key from
// update_pubkey.b64 in dir. It returns ("", nil) when no key is
// configured: unsigned updates are then accepted on SHA-256 alone,
// but a signed update with no key is refused by VerifyOffered.
func LoadPublicKey(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "update_pubkey.b64"))
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	key := strings.TrimSpace(string(data))
	if key == "" {
		return "", nil
	}
	return key, nil
}

// VerifyOffered enforces the full rule for one offered update: SHA-256
// must match, and when a signature is present it must verify. A present
// signature with no configured public key is a refusal.
func VerifyOffered(data []byte, sha256Hex, signature, publicKey string) error {
	if err := VerifySHA256(data, sha256Hex); err != nil {
		return err
	}
	if strings.TrimSpace(signature) != "" {
		if strings.TrimSpace(publicKey) == "" {
			return fmt.Errorf("update carries a signature but no update public key is configured (update_pubkey.b64); refusing to install")
		}
		if err := VerifySignature(data, signature, publicKey); err != nil {
			return err
		}
	}
	return nil
}

// Install atomically replaces the running executable at exePath with
// data (already verified by the caller). It writes to a temp file in
// the same directory, sets 0755, and renames over exePath. The caller
// should exit after a successful install so the new binary starts.
func Install(data []byte, exePath string) error {
	dir := filepath.Dir(exePath)
	tmp, err := os.CreateTemp(dir, ".null-agent-update-*")
	if err != nil {
		return fmt.Errorf("stage update: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("stage update: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("stage update: %w", err)
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		return fmt.Errorf("stage update: %w", err)
	}
	if err := os.Rename(tmpName, exePath); err != nil {
		return fmt.Errorf("install update: %w", err)
	}
	return nil
}
