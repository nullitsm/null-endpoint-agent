package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type vector struct {
	KID          string `json:"kid"`
	PublicKeyB64 string `json:"public_key_b64"`
	Artifact     string `json:"artifact"`
	ManifestJSON string `json:"manifest_json"`
	SignatureB64 string `json:"signature_b64"`
}

func loadVector(t *testing.T) vector {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "release_manifest_vector.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v vector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	return v
}

func vectorOffer(v vector) Offer {
	return Offer{
		Version:      "0.3.0",
		Signature:    v.SignatureB64,
		SignatureAlg: AlgManifest,
		SigningKID:   v.KID,
		ManifestJSON: v.ManifestJSON,
	}
}

func vectorOpts() VerifyOptions {
	return VerifyOptions{
		CurrentVersion: "0.2.0",
		OS:             "linux",
		Arch:           "amd64",
		Now:            time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC),
	}
}

// The same vector file is committed in the API repo; a signature
// produced by Python must verify in Go.
func TestManifestVectorVerifies(t *testing.T) {
	v := loadVector(t)
	keyring := Keyring{v.KID: {PublicKeyB64: v.PublicKeyB64}}
	manifest, err := VerifyManifestOffer(vectorOffer(v), keyring, vectorOpts())
	if err != nil {
		t.Fatalf("vector must verify: %v", err)
	}
	if manifest.Version != "0.3.0" || manifest.SizeBytes != int64(len(v.Artifact)) {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	// Exact size + hash streaming against the verified manifest.
	staged, err := StageVerified(strings.NewReader(v.Artifact), manifest, t.TempDir())
	if err != nil {
		t.Fatalf("stage vector artifact: %v", err)
	}
	data, _ := os.ReadFile(staged)
	if string(data) != v.Artifact {
		t.Fatalf("staged bytes differ")
	}
}

func TestManifestRefusals(t *testing.T) {
	v := loadVector(t)
	keyring := Keyring{v.KID: {PublicKeyB64: v.PublicKeyB64}}
	cases := []struct {
		name   string
		mutate func(o *Offer, opts *VerifyOptions)
	}{
		{"unsigned", func(o *Offer, _ *VerifyOptions) { o.Signature = "" }},
		{"raw alg via manifest path", func(o *Offer, _ *VerifyOptions) { o.SignatureAlg = AlgRaw }},
		{"tampered version", func(o *Offer, _ *VerifyOptions) {
			o.ManifestJSON = strings.Replace(o.ManifestJSON, `"0.3.0"`, `"9.9.9"`, 1)
			o.Version = "9.9.9"
		}},
		{"tampered sha256", func(o *Offer, _ *VerifyOptions) {
			o.ManifestJSON = strings.Replace(o.ManifestJSON, "3228cb", "000000", 1)
		}},
		{"os mismatch", func(_ *Offer, opts *VerifyOptions) { opts.OS = "darwin" }},
		{"arch mismatch", func(_ *Offer, opts *VerifyOptions) { opts.Arch = "arm64" }},
		{"downgrade", func(_ *Offer, opts *VerifyOptions) { opts.CurrentVersion = "0.4.0" }},
		{"equal version", func(_ *Offer, opts *VerifyOptions) { opts.CurrentVersion = "0.3.0" }},
		{"expired manifest", func(_ *Offer, opts *VerifyOptions) {
			opts.Now = time.Date(2027, 3, 12, 0, 0, 0, 0, time.UTC)
		}},
		{"rollback released_at", func(_ *Offer, opts *VerifyOptions) {
			opts.LastReleasedAt = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		}},
	}
	for _, tc := range cases {
		offer := vectorOffer(v)
		opts := vectorOpts()
		tc.mutate(&offer, &opts)
		if _, err := VerifyManifestOffer(offer, keyring, opts); err == nil {
			t.Fatalf("%s: must be refused", tc.name)
		}
	}
	// Unknown kid.
	if _, err := VerifyManifestOffer(vectorOffer(v), Keyring{}, vectorOpts()); err == nil {
		t.Fatal("unknown kid must be refused")
	}
	// Placeholder key refused outside the dev hatch, allowed inside it.
	placeholder := Keyring{v.KID: {PublicKeyB64: v.PublicKeyB64, Placeholder: true}}
	if _, err := VerifyManifestOffer(vectorOffer(v), placeholder, vectorOpts()); err == nil {
		t.Fatal("placeholder key must be refused outside dev hatch")
	}
	opts := vectorOpts()
	opts.AllowPlaceholder = true
	if _, err := VerifyManifestOffer(vectorOffer(v), placeholder, opts); err != nil {
		t.Fatalf("placeholder key inside dev hatch must verify: %v", err)
	}
	// Embedded keyring ships placeholder-only: real offers fail closed.
	if _, err := VerifyManifestOffer(vectorOffer(v), EmbeddedKeyring, vectorOpts()); err == nil {
		t.Fatal("embedded placeholder keyring must refuse real offers")
	}
}

func TestStageVerifiedExactSizeAndHash(t *testing.T) {
	v := loadVector(t)
	manifest, err := ParseManifest(v.ManifestJSON)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := StageVerified(strings.NewReader(v.Artifact+"x"), manifest, dir); err == nil {
		t.Fatal("oversize download must be refused")
	}
	if _, err := StageVerified(strings.NewReader(v.Artifact[:10]), manifest, dir); err == nil {
		t.Fatal("undersize download must be refused")
	}
	tampered := []byte(v.Artifact)
	tampered[0] ^= 0xff
	if _, err := StageVerified(strings.NewReader(string(tampered)), manifest, dir); err == nil {
		t.Fatal("hash mismatch must be refused")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("refused staging must leave no files, got %d", len(entries))
	}
}

func TestInstallStagedPrevAndMarker(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "null-agent")
	if err := os.WriteFile(exe, []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(dir, ".staged")
	if err := os.WriteFile(staged, []byte("new binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := InstallStaged(staged, exe, "0.3.0", "2026-12-11T00:00:00Z"); err != nil {
		t.Fatalf("InstallStaged: %v", err)
	}
	if data, _ := os.ReadFile(exe); string(data) != "new binary" {
		t.Fatalf("exe = %q", data)
	}
	if data, _ := os.ReadFile(PrevPath(exe)); string(data) != "old binary" {
		t.Fatalf(".prev = %q, want old binary", data)
	}
	// Marker self-check: matching version clears, mismatch keeps + warns.
	line, cleared := CheckPendingMarker(exe, "0.2.0")
	if cleared || !strings.Contains(line, "No automatic rollback") {
		t.Fatalf("mismatch must warn without clearing: %q cleared=%v", line, cleared)
	}
	line, cleared = CheckPendingMarker(exe, "0.3.0")
	if !cleared || !strings.Contains(line, "self-check ok") {
		t.Fatalf("match must clear: %q cleared=%v", line, cleared)
	}
	if _, err := os.Stat(MarkerPath(exe)); !os.IsNotExist(err) {
		t.Fatal("marker must be removed after successful self-check")
	}
}

func TestRawOfferTransition(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("raw artifact bytes")
	sum := sha256.Sum256(data)
	kid := KidForPublicKey(pub)
	keyring := Keyring{kid: {PublicKeyB64: base64.StdEncoding.EncodeToString(pub)}}
	offer := Offer{
		Version:      "0.3.0",
		SHA256:       hex.EncodeToString(sum[:]),
		Signature:    base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)),
		SignatureAlg: AlgRaw,
		SigningKID:   kid,
	}
	opts := vectorOpts()
	if err := VerifyRawOffer(offer, data, keyring, opts); err != nil {
		t.Fatalf("valid raw offer must verify in transition: %v", err)
	}
	unsigned := offer
	unsigned.Signature = ""
	if err := VerifyRawOffer(unsigned, data, keyring, opts); err == nil {
		t.Fatal("unsigned raw offer must be refused")
	}
	noKid := offer
	noKid.SigningKID = ""
	if err := VerifyRawOffer(noKid, data, keyring, opts); err == nil {
		t.Fatal("raw offer without kid must be refused")
	}
	downgrade := opts
	downgrade.CurrentVersion = "9.9.9"
	if err := VerifyRawOffer(offer, data, keyring, downgrade); err == nil {
		t.Fatal("raw downgrade must be refused")
	}
}

func TestCompareVersions(t *testing.T) {
	if c, _ := CompareVersions("0.3.0", "0.2.9"); c != 1 {
		t.Fatalf("0.3.0 > 0.2.9, got %d", c)
	}
	if c, _ := CompareVersions("v1.0", "1.0.0"); c != 0 {
		t.Fatalf("v1.0 == 1.0.0, got %d", c)
	}
	if _, err := CompareVersions("1.0-beta", "1.0"); err == nil {
		t.Fatal("unparseable version must error")
	}
}
