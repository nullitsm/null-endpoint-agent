package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifySHA256(t *testing.T) {
	data := []byte("null-agent-0.1.0-binary-bytes")
	sum := sha256.Sum256(data)
	good := hex.EncodeToString(sum[:])
	if err := VerifySHA256(data, good); err != nil {
		t.Fatalf("good digest must verify: %v", err)
	}
	if err := VerifySHA256(data, "deadbeef"); err == nil {
		t.Fatal("bad digest must fail")
	}
	if err := VerifySHA256(data, ""); err == nil {
		t.Fatal("empty digest must fail")
	}
	if err := VerifySHA256([]byte("tampered"), good); err == nil {
		t.Fatal("tampered bytes must fail")
	}
}

func TestVerifySignatureRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	data := []byte("update bytes")
	sig := ed25519.Sign(priv, data)
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	sigB64 := base64.StdEncoding.EncodeToString(sig)
	if err := VerifySignature(data, sigB64, pubB64); err != nil {
		t.Fatalf("valid signature must verify: %v", err)
	}
	if err := VerifySignature([]byte("other bytes"), sigB64, pubB64); err == nil {
		t.Fatal("signature over different bytes must fail")
	}
	if err := VerifySignature(data, sigB64, base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("short public key must fail")
	}
}

func TestVerifyOfferedRefusesUnsignedAndKeyless(t *testing.T) {
	data := []byte("update bytes")
	sum := sha256.Sum256(data)
	good := hex.EncodeToString(sum[:])
	// Signed update, no configured key: refuse.
	if err := VerifyOffered(data, good, base64.StdEncoding.EncodeToString([]byte("sig")), ""); err == nil {
		t.Fatal("signed update with no configured key must be refused")
	}
	// Unsigned update with a good SHA-256: REFUSED. The digest comes
	// from the same server response, so it proves nothing.
	if err := VerifyOffered(data, good, "", ""); err == nil {
		t.Fatal("unsigned update must be refused even with a good SHA-256")
	}
}

func TestLoadPublicKeyMissing(t *testing.T) {
	key, err := LoadPublicKey(t.TempDir())
	if err != nil || key != "" {
		t.Fatalf("missing key file must return empty key, got %q, %v", key, err)
	}
}

func TestInstallReplacesExecutable(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "null-agent")
	if err := os.WriteFile(exe, []byte("old binary"), 0o755); err != nil {
		t.Fatalf("write old exe: %v", err)
	}
	if err := Install([]byte("new binary"), exe); err != nil {
		t.Fatalf("Install: %v", err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatalf("read new exe: %v", err)
	}
	if string(data) != "new binary" {
		t.Fatalf("expected new binary content, got %q", string(data))
	}
	info, err := os.Stat(exe)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("installed binary permissions = %o, want 0755", info.Mode().Perm())
	}
}
