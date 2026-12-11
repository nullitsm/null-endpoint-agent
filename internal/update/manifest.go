package update

// Signed release manifests (API_CONTRACT.md section 9.6).
//
// Signed bytes are "null-agent-release-v1\n" + canonical_json(manifest),
// where the manifest binds version/os/arch/sha256/size_bytes/
// released_at/expires_at/signing_kid. The server delivers the exact
// canonical manifest string (manifest_json); the agent verifies the
// signature over those delivered bytes and never re-canonicalizes for
// verification, so Python/Go JSON differences cannot break or bypass
// the check. (The agent does check the delivered string IS canonical,
// so a rewritten manifest is refused even before signature checks.)
//
// Trust root: release public keys are EMBEDDED in the binary
// (EmbeddedKeyring). update_pubkey.b64 in the config dir is no longer
// a trust root: anyone who can write the config dir could otherwise
// replace the update key and turn a credential leak into permanent
// code execution. The file is honored only as a dev key, with
// --allow-dev-update-key against a loopback server.
//
// The embedded entry below is a PLACEHOLDER/TEST key, clearly marked:
// its private seed is public test-vector material, so verification
// refuses placeholder keys outside the loopback dev hatch. A real
// release key is generated and custodied by the operator (Miah's
// decision); its public half replaces/adds to this keyring in a new
// agent build, and the matching kid:publickey pair is configured on
// the API (NULL_AGENT_RELEASE_PUBLIC_KEYS). Until then the agent
// installs no updates: fail closed, by design.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// Domain is the signature domain-separation prefix.
	Domain = "null-agent-release-v1"
	// AlgManifest is the current signature scheme.
	AlgManifest = "ed25519-manifest-v1"
	// AlgRaw is the legacy raw-artifact-bytes scheme, accepted for one
	// transition cycle only with a known kid. Unsigned offers are
	// refused immediately, full stop.
	AlgRaw = "ed25519-raw-v1"
)

// KeyEntry is one trusted release public key.
type KeyEntry struct {
	PublicKeyB64 string
	// NotAfter, when non-zero, retires the key after that time.
	NotAfter time.Time
	// Placeholder marks test/placeholder keys that must never verify a
	// real update outside the loopback dev hatch.
	Placeholder bool
}

// Keyring maps kid (first 16 hex of SHA-256 of the raw public key) to
// the trusted key.
type Keyring map[string]KeyEntry

// EmbeddedKeyring is the agent's update trust root, compiled in.
//
// PLACEHOLDER/TEST KEY ONLY (kid 2945168abb983979): the matching
// private seed is published test-vector material
// (internal/update/testdata/release_manifest_vector.json) and must
// never sign a real release. Placeholder entries are refused by
// VerifyManifestOffer unless the loopback dev hatch is in use. Add
// the real operator release public key here (and keep the old kid
// during rotation) before shipping self-update to a fleet.
var EmbeddedKeyring = Keyring{
	"2945168abb983979": {
		PublicKeyB64: "go/qKY9hUGi28Y01rOU1wPMaLxWbYGR7Sh3BwIh09Rc=",
		Placeholder:  true,
	},
}

// KidForPublicKey derives the kid for a raw 32-byte public key.
func KidForPublicKey(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:16]
}

// Manifest is the signed release manifest (v1).
type Manifest struct {
	V          int    `json:"v"`
	Version    string `json:"version"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	SHA256     string `json:"sha256"`
	SizeBytes  int64  `json:"size_bytes"`
	ReleasedAt string `json:"released_at"`
	ExpiresAt  string `json:"expires_at"`
	SigningKID string `json:"signing_kid"`
}

// Offer is one updates/check offer, as delivered.
type Offer struct {
	Version      string
	SHA256       string
	Signature    string
	SignatureAlg string
	SigningKID   string
	ManifestJSON string
	SizeBytes    int64
}

// VerifyOptions carries the agent-side facts an offer is checked
// against. Now should be server time (updates/check server_time) when
// available, not the raw local clock.
type VerifyOptions struct {
	CurrentVersion string
	OS             string
	Arch           string
	Now            time.Time
	// LastReleasedAt is the released_at of the last accepted release
	// (anti-rollback); zero disables the check.
	LastReleasedAt time.Time
	// AllowPlaceholder permits placeholder/test keys. Only the
	// loopback dev hatch may set this.
	AllowPlaceholder bool
}

func (k Keyring) lookup(kid string, now time.Time, allowPlaceholder bool) (ed25519.PublicKey, error) {
	entry, ok := k[kid]
	if !ok {
		return nil, fmt.Errorf("unknown release signing kid %q: not in the embedded keyring; refusing update", kid)
	}
	if entry.Placeholder && !allowPlaceholder {
		return nil, fmt.Errorf("release signing kid %q is a placeholder/test key; refusing update until a real release key is embedded", kid)
	}
	if !entry.NotAfter.IsZero() && now.After(entry.NotAfter) {
		return nil, fmt.Errorf("release signing kid %q retired at %s; refusing update", kid, entry.NotAfter.Format(time.RFC3339))
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(entry.PublicKeyB64))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("embedded key for kid %q is malformed; refusing update", kid)
	}
	if KidForPublicKey(raw) != kid {
		return nil, fmt.Errorf("embedded key does not match kid %q; refusing update", kid)
	}
	return ed25519.PublicKey(raw), nil
}

// ParseManifest strictly parses a delivered manifest string and checks
// it is in canonical form.
func ParseManifest(manifestJSON string) (*Manifest, error) {
	if strings.TrimSpace(manifestJSON) == "" {
		return nil, fmt.Errorf("update offer carries no manifest; refusing unsigned/unbound update")
	}
	dec := json.NewDecoder(strings.NewReader(manifestJSON))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest is not valid: %w", err)
	}
	if m.V != 1 {
		return nil, fmt.Errorf("unsupported manifest version %d; refusing update", m.V)
	}
	if m.Version == "" || m.OS == "" || m.Arch == "" || m.SigningKID == "" {
		return nil, fmt.Errorf("manifest is missing version/os/arch/signing_kid; refusing update")
	}
	if len(m.SHA256) != 64 {
		return nil, fmt.Errorf("manifest sha256 is not 64 hex chars; refusing update")
	}
	if _, err := hex.DecodeString(m.SHA256); err != nil || m.SHA256 != strings.ToLower(m.SHA256) {
		return nil, fmt.Errorf("manifest sha256 is not lowercase hex; refusing update")
	}
	if m.SizeBytes <= 0 {
		return nil, fmt.Errorf("manifest size_bytes must be positive; refusing update")
	}
	if _, err := time.Parse(time.RFC3339, m.ReleasedAt); err != nil {
		return nil, fmt.Errorf("manifest released_at is not RFC3339; refusing update")
	}
	if _, err := time.Parse(time.RFC3339, m.ExpiresAt); err != nil {
		return nil, fmt.Errorf("manifest expires_at is not RFC3339; refusing update")
	}
	if canonicalManifestJSON(&m) != manifestJSON {
		return nil, fmt.Errorf("manifest_json is not in canonical form; refusing update")
	}
	return &m, nil
}

// canonicalManifestJSON renders the manifest exactly as the signer did:
// keys sorted, no whitespace, integers bare.
func canonicalManifestJSON(m *Manifest) string {
	fields := map[string]string{
		"arch":        strconv.Quote(m.Arch),
		"expires_at":  strconv.Quote(m.ExpiresAt),
		"os":          strconv.Quote(m.OS),
		"released_at": strconv.Quote(m.ReleasedAt),
		"sha256":      strconv.Quote(m.SHA256),
		"signing_kid": strconv.Quote(m.SigningKID),
		"size_bytes":  strconv.FormatInt(m.SizeBytes, 10),
		"v":           strconv.Itoa(m.V),
		"version":     strconv.Quote(m.Version),
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Quote(k))
		b.WriteByte(':')
		b.WriteString(fields[k])
	}
	b.WriteByte('}')
	return b.String()
}

// CompareVersions compares dotted-numeric versions: -1, 0, or 1.
// A leading "v" is stripped. Unparseable segments are an error, never
// silently zero: a version the agent cannot order is not installable.
func CompareVersions(a, b string) (int, error) {
	pa, err := parseVersion(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseVersion(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int64
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x < y {
				return -1, nil
			}
			return 1, nil
		}
	}
	return 0, nil
}

func parseVersion(v string) ([]int64, error) {
	v = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "v"))
	if v == "" {
		return nil, fmt.Errorf("empty version")
	}
	parts := strings.Split(v, ".")
	out := make([]int64, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseInt(p, 10, 64)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("version %q is not dotted-numeric", v)
		}
		out[i] = n
	}
	return out, nil
}

// VerifyManifestOffer verifies a manifest-v1 offer end to end, before
// anything is downloaded: signature against an embedded kid, platform
// match, strictly-newer version (downgrade refusal), expiry against
// server time, and anti-rollback against the last accepted release.
// It returns the verified manifest; the caller then streams the
// download checking exact size + SHA-256 against it.
func VerifyManifestOffer(offer Offer, keyring Keyring, opts VerifyOptions) (*Manifest, error) {
	if offer.SignatureAlg != AlgManifest {
		return nil, fmt.Errorf("signature_alg %q is not %q; refusing update", offer.SignatureAlg, AlgManifest)
	}
	if strings.TrimSpace(offer.Signature) == "" {
		return nil, fmt.Errorf("update offer is unsigned; refusing to install")
	}
	manifest, err := ParseManifest(offer.ManifestJSON)
	if err != nil {
		return nil, err
	}
	if offer.SigningKID != "" && offer.SigningKID != manifest.SigningKID {
		return nil, fmt.Errorf("offer signing_kid does not match manifest signing_kid; refusing update")
	}
	if offer.Version != "" && offer.Version != manifest.Version {
		return nil, fmt.Errorf("offer version does not match manifest version; refusing update")
	}
	if offer.SHA256 != "" && !strings.EqualFold(offer.SHA256, manifest.SHA256) {
		return nil, fmt.Errorf("offer sha256 does not match manifest sha256; refusing update")
	}
	if offer.SizeBytes != 0 && offer.SizeBytes != manifest.SizeBytes {
		return nil, fmt.Errorf("offer size_bytes does not match manifest size_bytes; refusing update")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	pub, err := keyring.lookup(manifest.SigningKID, now, opts.AllowPlaceholder)
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(offer.Signature))
	if err != nil {
		return nil, fmt.Errorf("signature is not valid base64; refusing update")
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("signature is %d bytes, expected %d; refusing update", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, []byte(Domain+"\n"+offer.ManifestJSON), sig) {
		return nil, fmt.Errorf("manifest signature verification failed; refusing update")
	}
	if manifest.OS != opts.OS || manifest.Arch != opts.Arch {
		return nil, fmt.Errorf(
			"manifest is for %s/%s, this agent is %s/%s; refusing update",
			manifest.OS, manifest.Arch, opts.OS, opts.Arch,
		)
	}
	cmp, err := CompareVersions(manifest.Version, opts.CurrentVersion)
	if err != nil {
		return nil, fmt.Errorf("cannot order offered version: %w; refusing update", err)
	}
	if cmp <= 0 {
		return nil, fmt.Errorf(
			"offered version %s is not newer than running version %s; refusing downgrade/equal update",
			manifest.Version, opts.CurrentVersion,
		)
	}
	released, _ := time.Parse(time.RFC3339, manifest.ReleasedAt)
	expires, _ := time.Parse(time.RFC3339, manifest.ExpiresAt)
	if !expires.After(released) {
		return nil, fmt.Errorf("manifest expires_at is not after released_at; refusing update")
	}
	if released.After(now.Add(5 * time.Minute)) {
		return nil, fmt.Errorf("manifest released_at is in the future; refusing update")
	}
	if !expires.After(now) {
		return nil, fmt.Errorf("manifest expired at %s; refusing update (operator must re-register to re-sign)", manifest.ExpiresAt)
	}
	if !opts.LastReleasedAt.IsZero() && released.Before(opts.LastReleasedAt.Add(-5*time.Minute)) {
		return nil, fmt.Errorf(
			"manifest released_at %s predates the last accepted release; refusing rollback",
			manifest.ReleasedAt,
		)
	}
	return manifest, nil
}

// VerifyRawOffer is the one-cycle transition path for legacy
// ed25519-raw-v1 offers: signature over the artifact bytes, but only
// with a known embedded kid, a strictly newer version, and a matching
// SHA-256. Unsigned offers never reach here successfully.
func VerifyRawOffer(offer Offer, data []byte, keyring Keyring, opts VerifyOptions) error {
	if strings.TrimSpace(offer.Signature) == "" {
		return fmt.Errorf("update offer is unsigned; refusing to install")
	}
	if offer.SigningKID == "" {
		return fmt.Errorf("legacy raw-signed offer carries no signing_kid; refusing update")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	pub, err := keyring.lookup(offer.SigningKID, now, opts.AllowPlaceholder)
	if err != nil {
		return err
	}
	cmp, err := CompareVersions(offer.Version, opts.CurrentVersion)
	if err != nil {
		return fmt.Errorf("cannot order offered version: %w; refusing update", err)
	}
	if cmp <= 0 {
		return fmt.Errorf(
			"offered version %s is not newer than running version %s; refusing downgrade/equal update",
			offer.Version, opts.CurrentVersion,
		)
	}
	if err := VerifySHA256(data, offer.SHA256); err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(offer.Signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("signature is not a 64-byte base64 Ed25519 signature; refusing update")
	}
	if !ed25519.Verify(pub, data, sig) {
		return fmt.Errorf("raw signature verification failed; refusing update")
	}
	return nil
}
