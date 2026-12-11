// Package update verifies and installs agent updates offered through
// the server's updates/check endpoint (API_CONTRACT.md section 9.6).
//
// Fail closed: an update is installed ONLY when offered by that
// endpoint with a manifest signature that verifies against a public
// key embedded in this binary (see manifest.go), for this platform,
// strictly newer than the running version, unexpired. Unsigned offers
// are refused, full stop: a SHA-256 from the same server response
// proves nothing against a compromised or impersonated server.
//
// Install safety: the download is streamed to a staging file with an
// exact size cap and SHA-256 checked while streaming; install keeps
// the previous binary as <exe>.prev, writes an update-pending marker,
// fsyncs, and renames over the executable. On next start the marker
// is self-checked (version matches) and cleared, or loud restore
// instructions are logged. There is NO automatic rollback: the agent
// has no supervisor, so restoring .prev is an operator/service-
// wrapper action. Do not claim otherwise.
package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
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

// LoadPublicKey reads a DEV update key from update_pubkey.b64 in dir.
// It is not a trust root: callers may honor it only with
// --allow-dev-update-key against a loopback server. Returns ("", nil)
// when no file exists.
func LoadPublicKey(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "update_pubkey.b64"))
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// DevKeyring builds a keyring from a dev public key (loopback hatch
// only). The entry is marked Placeholder so it can never be confused
// with an embedded production key; verification with it requires
// AllowPlaceholder, which only the dev hatch sets.
func DevKeyring(publicKeyB64 string) (Keyring, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(publicKeyB64))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("dev update public key is not a base64 32-byte Ed25519 key")
	}
	return Keyring{
		KidForPublicKey(raw): {PublicKeyB64: publicKeyB64, Placeholder: true},
	}, nil
}

// VerifyOffered is the legacy in-memory check, kept for transition
// callers. It now fails closed: an unsigned offer is refused, and a
// signed offer needs its key. New code uses VerifyManifestOffer plus
// StageVerified.
func VerifyOffered(data []byte, sha256Hex, signature, publicKey string) error {
	if strings.TrimSpace(signature) == "" {
		return fmt.Errorf("update offer is unsigned; refusing to install")
	}
	if strings.TrimSpace(publicKey) == "" {
		return fmt.Errorf("update carries a signature but no trusted public key is available; refusing to install")
	}
	if err := VerifySHA256(data, sha256Hex); err != nil {
		return err
	}
	return VerifySignature(data, signature, publicKey)
}

// StageVerified streams r to a staging file in dir, hashing while
// streaming, and requires the byte count to equal manifest.SizeBytes
// EXACTLY (zero tolerance) and the SHA-256 to equal manifest.SHA256
// before the staged file is returned. On any mismatch the staging
// file is removed and nothing is installable.
func StageVerified(r io.Reader, manifest *Manifest, dir string) (string, error) {
	if manifest == nil {
		return "", fmt.Errorf("no verified manifest; refusing to stage update")
	}
	tmp, err := os.CreateTemp(dir, ".null-agent-update-*")
	if err != nil {
		return "", fmt.Errorf("stage update: %w", err)
	}
	tmpName := tmp.Name()
	fail := func(err error) (string, error) {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	digest := sha256.New()
	// Read at most size+1 bytes: one byte over the manifest size is a
	// refusal, and a hostile server cannot fill the disk.
	written, err := io.Copy(io.MultiWriter(tmp, digest), io.LimitReader(r, manifest.SizeBytes+1))
	if err != nil {
		return fail(fmt.Errorf("download update: %w", err))
	}
	if written != manifest.SizeBytes {
		return fail(fmt.Errorf(
			"downloaded size %d does not exactly match manifest size_bytes %d; refusing update",
			written, manifest.SizeBytes,
		))
	}
	if got := hex.EncodeToString(digest.Sum(nil)); got != manifest.SHA256 {
		return fail(fmt.Errorf("SHA-256 mismatch: downloaded bytes do not match the signed manifest; refusing update"))
	}
	if err := tmp.Sync(); err != nil {
		return fail(fmt.Errorf("stage update fsync: %w", err))
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("stage update: %w", err)
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("stage update: %w", err)
	}
	return tmpName, nil
}

// PendingMarker records an installed-but-not-yet-self-checked update.
type PendingMarker struct {
	Version     string `json:"version"`
	ReleasedAt  string `json:"released_at,omitempty"`
	PrevPath    string `json:"prev_path"`
	InstalledAt string `json:"installed_at"`
}

// MarkerPath is the update-pending marker next to the executable.
func MarkerPath(exePath string) string {
	return filepath.Join(filepath.Dir(exePath), ".null-agent-update-pending.json")
}

// PrevPath is where the previous binary is kept.
func PrevPath(exePath string) string { return exePath + ".prev" }

// InstallStaged installs a verified staged file over exePath: copies
// the current binary to <exe>.prev (fsync), writes the pending marker
// (fsync), then renames the staged file over the executable and
// fsyncs the directory. The caller should exit so the new binary
// starts and self-checks the marker. No automatic rollback is
// claimed: if the new binary cannot start, the operator or service
// wrapper restores .prev.
func InstallStaged(stagedPath, exePath, version, releasedAt string) error {
	if err := copyFileSync(exePath, PrevPath(exePath), 0o755); err != nil {
		return fmt.Errorf("keep previous binary: %w", err)
	}
	marker := PendingMarker{
		Version:     version,
		ReleasedAt:  releasedAt,
		PrevPath:    PrevPath(exePath),
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
	}
	data, err := json.Marshal(marker)
	if err != nil {
		return err
	}
	if err := writeFileSync(MarkerPath(exePath), data, 0o644); err != nil {
		return fmt.Errorf("write update-pending marker: %w", err)
	}
	if err := os.Rename(stagedPath, exePath); err != nil {
		return fmt.Errorf("install update: %w", err)
	}
	return syncDir(filepath.Dir(exePath))
}

// Install installs already-verified bytes. Kept for transition
// callers; it stages through the same .prev + marker path. Version is
// unknown here, so the marker records an empty version and the
// self-check will ask the operator to confirm. Prefer InstallStaged
// with the manifest version.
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
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("stage update fsync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("stage update: %w", err)
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		return fmt.Errorf("stage update: %w", err)
	}
	return InstallStaged(tmpName, exePath, "", "")
}

// CheckPendingMarker self-checks an update-pending marker at startup.
// It returns a log line ("" when no marker) and whether the marker was
// cleared. A version mismatch keeps the marker and tells the operator
// exactly how to restore .prev; it never rolls back automatically.
func CheckPendingMarker(exePath, currentVersion string) (string, bool) {
	data, err := os.ReadFile(MarkerPath(exePath))
	if err != nil {
		return "", false
	}
	var marker PendingMarker
	if err := json.Unmarshal(data, &marker); err != nil {
		return fmt.Sprintf(
			"WARNING: unreadable update-pending marker %s (%v); previous binary kept at %s; inspect before deleting the marker",
			MarkerPath(exePath), err, PrevPath(exePath),
		), false
	}
	if marker.Version != "" && marker.Version == currentVersion {
		_ = os.Remove(MarkerPath(exePath))
		return fmt.Sprintf(
			"update to %s self-check ok (running version matches marker); previous binary kept at %s",
			marker.Version, marker.PrevPath,
		), true
	}
	return fmt.Sprintf(
		"WARNING: update-pending marker expects version %q but running version is %q; "+
			"the new binary may not have started correctly. No automatic rollback: "+
			"to restore, stop the agent, copy %s over %s, and remove %s",
		marker.Version, currentVersion, marker.PrevPath, exePath, MarkerPath(exePath),
	), false
}

// State is the agent's accepted-release record (anti-rollback),
// stored in the config dir.
type State struct {
	LastVersion    string `json:"last_version,omitempty"`
	LastReleasedAt string `json:"last_released_at,omitempty"`
}

// LoadState reads update_state.json from dir; missing file is empty state.
func LoadState(dir string) State {
	data, err := os.ReadFile(filepath.Join(dir, "update_state.json"))
	if err != nil {
		return State{}
	}
	var st State
	if json.Unmarshal(data, &st) != nil {
		return State{}
	}
	return st
}

// SaveState atomically records an accepted release.
func SaveState(dir string, st State) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".update-state-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(dir, "update_state.json")); err != nil {
		return err
	}
	return syncDir(dir)
}

func copyFileSync(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".null-agent-prev-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	return syncDir(filepath.Dir(dst))
}

func writeFileSync(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".null-agent-marker-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
