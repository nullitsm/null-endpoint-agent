package jobs

import (
	"context"
	"strings"
	"testing"
)

// Fixture output below is synthetic, shaped like real `fdesetup
// status` output. It is not a measurement from a real Mac.

func fixtureDarwinEnv(outputs map[string]string) *darwinEnv {
	return &darwinEnv{
		run: func(ctx context.Context, name string, args ...string) (string, error) {
			key := name + " " + strings.Join(args, " ")
			if out, ok := outputs[key]; ok {
				return out, nil
			}
			return "", errFixtureCommandNotFound
		},
	}
}

func TestParseFileVaultStatus(t *testing.T) {
	cases := []struct {
		out  string
		want fileVaultState
	}{
		{"FileVault is On.\n", fileVaultOn},
		{"FileVault is Off.\n", fileVaultOff},
		// Deferred enablement: still off until restart.
		{"FileVault is Off, but will be enabled after the next restart.\n", fileVaultOff},
		{"FileVault is On.\nEncryption in progress: Percent complete = 42.5\n", fileVaultEncrypting},
		{"", fileVaultUnknown},
		{"fdesetup: something unexpected\n", fileVaultUnknown},
	}
	for _, c := range cases {
		if got, _ := parseFileVaultStatus(c.out); got != c.want {
			t.Fatalf("parseFileVaultStatus(%q) = %v, want %v", c.out, got, c.want)
		}
	}
}

func TestDarwinFileVault(t *testing.T) {
	// On: pass, no finding.
	env := fixtureDarwinEnv(map[string]string{"fdesetup status": "FileVault is On.\n"})
	if f := env.checkFileVault(context.Background()); f != nil {
		t.Fatalf("expected no finding when FileVault is on, got %+v", f)
	}
	// Off: high finding, detection-only copy, no em dashes.
	env = fixtureDarwinEnv(map[string]string{"fdesetup status": "FileVault is Off.\n"})
	f := env.checkFileVault(context.Background())
	if f == nil || f.CheckID != "darwin-filevault-off" || f.Severity != "high" || f.OSFamily != "darwin" {
		t.Fatalf("expected high FileVault finding, got %+v", f)
	}
	if !strings.Contains(f.Remediation, "does not enable FileVault or manage recovery keys") {
		t.Fatalf("remediation must state detection only, got %q", f.Remediation)
	}
	if strings.Contains(f.Title+f.Evidence+f.Remediation, "—") {
		t.Fatalf("finding copy must not contain em dashes: %+v", f)
	}
	// Encrypting: medium finding, not a pass.
	env = fixtureDarwinEnv(map[string]string{
		"fdesetup status": "FileVault is On.\nEncryption in progress: Percent complete = 42.5\n",
	})
	if f := env.checkFileVault(context.Background()); f == nil || f.Severity != "medium" {
		t.Fatalf("expected medium in-progress finding, got %+v", f)
	}
	// Cannot run: unknown finding, never compliant.
	env = fixtureDarwinEnv(map[string]string{})
	f = env.checkFileVault(context.Background())
	if f == nil || f.Severity != "medium" || !strings.Contains(f.Title, "could not be verified") ||
		!strings.Contains(f.Evidence, "unknown, not compliant") {
		t.Fatalf("expected unknown-state finding when fdesetup fails, got %+v", f)
	}
	// Unparseable output: unknown finding, never compliant.
	env = fixtureDarwinEnv(map[string]string{"fdesetup status": "unexpected output\n"})
	f = env.checkFileVault(context.Background())
	if f == nil || !strings.Contains(f.Title, "could not be verified") ||
		!strings.Contains(f.Evidence, "unknown, not compliant") {
		t.Fatalf("expected unknown-state finding for unparseable output, got %+v", f)
	}
}

func TestDarwinCheckRegistry(t *testing.T) {
	checks := darwinMisconfigChecks()
	if len(checks) != 1 || checks[0].id != "darwin-filevault-off" {
		t.Fatalf("expected the single FileVault check, got %+v", checks)
	}
}
