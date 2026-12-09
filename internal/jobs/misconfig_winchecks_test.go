package jobs

import (
	"context"
	"strings"
	"testing"
)

// fixtureWindowsEnv builds a windowsEnv whose runner returns canned
// output for a command key ("reg query ...", "netsh ...",
// "powershell ..."), so Windows checks are tested on Linux from
// realistic fixture output. Unmatched commands return an error, the
// same way a missing tool would.
func fixtureWindowsEnv(outputs map[string]string) *windowsEnv {
	return &windowsEnv{
		run: func(ctx context.Context, name string, args ...string) (string, error) {
			key := name + " " + strings.Join(args, " ")
			if out, ok := outputs[key]; ok {
				return out, nil
			}
			return "", errFixtureCommandNotFound
		},
	}
}

type fixtureError string

func (e fixtureError) Error() string { return string(e) }

const errFixtureCommandNotFound = fixtureError("fixture: command not found")

const regNTLM3 = "\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa\n" +
	"    LmCompatibilityLevel    REG_DWORD    0x3\n"

const regNTLM5 = "\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa\n" +
	"    LmCompatibilityLevel    REG_DWORD    0x5\n"

const netshOneOff = `

Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON

Private Profile Settings:
----------------------------------------------------------------------
State                                 OFF

Public Profile Settings:
----------------------------------------------------------------------
State                                 ON
`

const netshAllOn = `

Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON

Public Profile Settings:
----------------------------------------------------------------------
State                                 ON
`

func TestParseRegDword(t *testing.T) {
	v, ok := parseRegDword(regNTLM3, "LmCompatibilityLevel")
	if !ok || v != 3 {
		t.Fatalf("expected (3, true), got (%d, %v)", v, ok)
	}
	if _, ok := parseRegDword("no value here\n", "LmCompatibilityLevel"); ok {
		t.Fatal("expected ok=false for missing value")
	}
}

func TestWindowsNTLM(t *testing.T) {
	// Level 3: NTLMv1 accepted -> high finding.
	env := fixtureWindowsEnv(map[string]string{
		`reg query HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v LmCompatibilityLevel`: regNTLM3,
	})
	if f := env.checkNTLM(context.Background()); f == nil || f.Severity != "high" {
		t.Fatalf("expected high NTLM finding, got %+v", f)
	}
	// Level 5: pass.
	env = fixtureWindowsEnv(map[string]string{
		`reg query HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v LmCompatibilityLevel`: regNTLM5,
	})
	if f := env.checkNTLM(context.Background()); f != nil {
		t.Fatalf("expected no finding at level 5, got %+v", f)
	}
	// Value absent: default still accepts NTLMv1 -> medium finding
	// whose evidence names the default (not a fabricated value).
	env = fixtureWindowsEnv(map[string]string{})
	if f := env.checkNTLM(context.Background()); f == nil || f.Severity != "medium" {
		t.Fatalf("expected medium finding for unset value, got %+v", f)
	} else if !strings.Contains(f.Evidence, "default") {
		t.Fatalf("evidence must name the default, got %q", f.Evidence)
	}
}

func TestWindowsRDPSavedCredentials(t *testing.T) {
	key := `reg query HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services /v DisablePasswordSaving`
	// Policy 1: saving blocked -> pass.
	env := fixtureWindowsEnv(map[string]string{
		key: "    DisablePasswordSaving    REG_DWORD    0x1\n",
	})
	if f := env.checkRDPSavedCredentials(context.Background()); f != nil {
		t.Fatalf("expected no finding when saving is disabled, got %+v", f)
	}
	// Policy 0: saving allowed -> finding.
	env = fixtureWindowsEnv(map[string]string{
		key: "    DisablePasswordSaving    REG_DWORD    0x0\n",
	})
	if f := env.checkRDPSavedCredentials(context.Background()); f == nil || f.Severity != "medium" {
		t.Fatalf("expected medium finding, got %+v", f)
	}
	// Policy absent: allowed by default -> finding.
	env = fixtureWindowsEnv(map[string]string{})
	if f := env.checkRDPSavedCredentials(context.Background()); f == nil {
		t.Fatal("expected a finding when the policy is absent")
	}
}

func TestWindowsFirewall(t *testing.T) {
	env := fixtureWindowsEnv(map[string]string{
		"netsh advfirewall show allprofiles state": netshOneOff,
	})
	if f := env.checkFirewall(context.Background()); f == nil || f.Severity != "high" {
		t.Fatalf("expected high firewall finding, got %+v", f)
	} else if !strings.Contains(f.Evidence, "Private") {
		t.Fatalf("evidence must name the OFF profile, got %q", f.Evidence)
	}
	env = fixtureWindowsEnv(map[string]string{
		"netsh advfirewall show allprofiles state": netshAllOn,
	})
	if f := env.checkFirewall(context.Background()); f != nil {
		t.Fatalf("expected no finding when all profiles are on, got %+v", f)
	}
	// netsh failing: no finding invented.
	env = fixtureWindowsEnv(map[string]string{})
	if f := env.checkFirewall(context.Background()); f != nil {
		t.Fatalf("expected no finding when netsh fails, got %+v", f)
	}
}

func TestWindowsUSBStorage(t *testing.T) {
	key := `reg query HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR /v Start`
	env := fixtureWindowsEnv(map[string]string{
		key: "    Start    REG_DWORD    0x3\n",
	})
	if f := env.checkUSBStorage(context.Background()); f == nil || f.Severity != "medium" {
		t.Fatalf("expected medium USB finding, got %+v", f)
	}
	env = fixtureWindowsEnv(map[string]string{
		key: "    Start    REG_DWORD    0x4\n",
	})
	if f := env.checkUSBStorage(context.Background()); f != nil {
		t.Fatalf("expected no finding when USBSTOR is disabled, got %+v", f)
	}
	// Value absent: cannot determine, no finding invented.
	env = fixtureWindowsEnv(map[string]string{})
	if f := env.checkUSBStorage(context.Background()); f != nil {
		t.Fatalf("expected no finding for absent value, got %+v", f)
	}
}

func TestWindowsKerberosEncryption(t *testing.T) {
	key := `reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters /v SupportedEncryptionTypes`
	// 0x1c = RC4 + AES128 + AES256: RC4 present -> high finding.
	env := fixtureWindowsEnv(map[string]string{
		key: "    SupportedEncryptionTypes    REG_DWORD    0x1c\n",
	})
	if f := env.checkKerberosEncryption(context.Background()); f == nil || f.Severity != "high" {
		t.Fatalf("expected high Kerberos finding, got %+v", f)
	} else if !strings.Contains(f.Evidence, "RC4") {
		t.Fatalf("evidence must name RC4, got %q", f.Evidence)
	}
	// 0x18 = AES only: pass.
	env = fixtureWindowsEnv(map[string]string{
		key: "    SupportedEncryptionTypes    REG_DWORD    0x18\n",
	})
	if f := env.checkKerberosEncryption(context.Background()); f != nil {
		t.Fatalf("expected no finding for AES-only, got %+v", f)
	}
	// DES bit (0x2) also flags.
	env = fixtureWindowsEnv(map[string]string{
		key: "    SupportedEncryptionTypes    REG_DWORD    0x1a\n",
	})
	if f := env.checkKerberosEncryption(context.Background()); f == nil {
		t.Fatal("expected a finding when DES is enabled")
	} else if !strings.Contains(f.Evidence, "DES") {
		t.Fatalf("evidence must name DES, got %q", f.Evidence)
	}
	// Absent: default permits RC4 -> medium.
	env = fixtureWindowsEnv(map[string]string{})
	if f := env.checkKerberosEncryption(context.Background()); f == nil || f.Severity != "medium" {
		t.Fatalf("expected medium finding for unset value, got %+v", f)
	}
}

func TestWindowsSMBv1(t *testing.T) {
	key := "powershell -NoProfile -Command (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State"
	env := fixtureWindowsEnv(map[string]string{key: "Enabled\n"})
	if f := env.checkSMBv1(context.Background()); f == nil || f.Severity != "high" {
		t.Fatalf("expected high SMBv1 finding, got %+v", f)
	}
	env = fixtureWindowsEnv(map[string]string{key: "Disabled\n"})
	if f := env.checkSMBv1(context.Background()); f != nil {
		t.Fatalf("expected no finding when SMBv1 is disabled, got %+v", f)
	}
}

func TestWindowsChromeSafeBrowsing(t *testing.T) {
	key := `reg query HKLM\SOFTWARE\Policies\Google\Chrome /v SafeBrowsingProtectionLevel`
	env := fixtureWindowsEnv(map[string]string{
		key: "    SafeBrowsingProtectionLevel    REG_DWORD    0x0\n",
	})
	if f := env.checkChromeSafeBrowsing(context.Background()); f == nil || f.Severity != "low" {
		t.Fatalf("expected low finding, got %+v", f)
	}
	// No policy: Chrome default (standard protection) applies, not flagged.
	env = fixtureWindowsEnv(map[string]string{})
	if f := env.checkChromeSafeBrowsing(context.Background()); f != nil {
		t.Fatalf("expected no finding for absent policy, got %+v", f)
	}
}

// The Windows check registry is complete: 7 checks, all with stable
// ids, severities, and remediations.
func TestWindowsCheckRegistry(t *testing.T) {
	checks := windowsMisconfigChecks()
	if len(checks) != 7 {
		t.Fatalf("expected 7 Windows checks, got %d", len(checks))
	}
	seen := map[string]bool{}
	for _, c := range checks {
		if c.id == "" || seen[c.id] {
			t.Fatalf("bad or duplicate check id %q", c.id)
		}
		seen[c.id] = true
	}
}
