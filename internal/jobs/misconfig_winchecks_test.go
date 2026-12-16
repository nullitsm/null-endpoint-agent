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

// The Windows check registry is complete: 8 checks, all with stable
// ids, severities, and remediations.
func TestWindowsCheckRegistry(t *testing.T) {
	checks := windowsMisconfigChecks()
	if len(checks) != 8 {
		t.Fatalf("expected 8 Windows checks, got %d", len(checks))
	}
	seen := map[string]bool{}
	for _, c := range checks {
		if c.id == "" || seen[c.id] {
			t.Fatalf("bad or duplicate check id %q", c.id)
		}
		seen[c.id] = true
	}
}

// --- BitLocker ---------------------------------------------------------------
// Fixture output below is synthetic, shaped like the pipe-delimited
// lines the check's Get-BitLockerVolume command prints. It is not a
// measurement from a real Windows host.

const bitlockerCmdKey = `powershell -NoProfile -Command Get-BitLockerVolume | ForEach-Object { "$($_.MountPoint)|$($_.VolumeStatus)|$($_.ProtectionStatus)|$($_.EncryptionPercentage)" }`

func TestParseBitLockerVolumes(t *testing.T) {
	volumes, ok := parseBitLockerVolumes("C:|FullyEncrypted|On|100\nD:|FullyDecrypted|Off|0\n")
	if !ok || len(volumes) != 2 {
		t.Fatalf("expected 2 volumes, got %+v (ok=%v)", volumes, ok)
	}
	if volumes[0].mountPoint != "C:" || volumes[0].volumeStatus != "FullyEncrypted" ||
		volumes[0].protectionStatus != "On" || volumes[0].encryptionPercentage != 100 {
		t.Fatalf("bad first volume: %+v", volumes[0])
	}
	if _, ok := parseBitLockerVolumes(""); ok {
		t.Fatal("expected ok=false for empty output")
	}
	if _, ok := parseBitLockerVolumes("Get-BitLockerVolume : The term is not recognized\n"); ok {
		t.Fatal("expected ok=false for unparseable output")
	}
}

func TestWindowsBitLocker(t *testing.T) {
	// Fully encrypted with protection on: pass.
	env := fixtureWindowsEnv(map[string]string{bitlockerCmdKey: "C:|FullyEncrypted|On|100\n"})
	if f := env.checkBitLocker(context.Background()); f != nil {
		t.Fatalf("expected no finding when BitLocker is on, got %+v", f)
	}
	// Fully decrypted, protection off: high finding naming the volume.
	env = fixtureWindowsEnv(map[string]string{bitlockerCmdKey: "C:|FullyDecrypted|Off|0\n"})
	f := env.checkBitLocker(context.Background())
	if f == nil || f.CheckID != "win-bitlocker-not-enabled" || f.Severity != "high" {
		t.Fatalf("expected high BitLocker finding, got %+v", f)
	}
	if !strings.Contains(f.Evidence, "C:") || !strings.Contains(f.Evidence, "FullyDecrypted") {
		t.Fatalf("evidence must name the volume and state, got %q", f.Evidence)
	}
	if !strings.Contains(f.Remediation, "does not enable BitLocker or manage recovery keys") {
		t.Fatalf("remediation must state detection only, got %q", f.Remediation)
	}
	if strings.Contains(f.Title+f.Evidence+f.Remediation, "—") {
		t.Fatalf("finding copy must not contain em dashes: %+v", f)
	}
	// Encrypted but protection off (suspended, clear key): high.
	env = fixtureWindowsEnv(map[string]string{bitlockerCmdKey: "C:|FullyEncrypted|Off|100\n"})
	if f := env.checkBitLocker(context.Background()); f == nil || f.Severity != "high" {
		t.Fatalf("expected high finding for protection off, got %+v", f)
	}
	// One protected volume and one not: finding names only the bad one.
	env = fixtureWindowsEnv(map[string]string{bitlockerCmdKey: "C:|FullyEncrypted|On|100\nD:|FullyDecrypted|Off|0\n"})
	f = env.checkBitLocker(context.Background())
	if f == nil || !strings.Contains(f.Evidence, "D:") || strings.Contains(f.Evidence, "C:") {
		t.Fatalf("evidence must name only the unprotected volume, got %+v", f)
	}
	// Encryption in progress with protection on: medium, not a pass.
	env = fixtureWindowsEnv(map[string]string{bitlockerCmdKey: "C:|EncryptionInProgress|On|42\n"})
	if f := env.checkBitLocker(context.Background()); f == nil || f.Severity != "medium" ||
		!strings.Contains(f.Title, "in progress") {
		t.Fatalf("expected medium in-progress finding, got %+v", f)
	}
	// Unknown protection status: unknown finding, never compliant.
	env = fixtureWindowsEnv(map[string]string{bitlockerCmdKey: "C:|FullyEncrypted|Unknown|100\n"})
	f = env.checkBitLocker(context.Background())
	if f == nil || !strings.Contains(f.Title, "could not be verified") ||
		!strings.Contains(f.Evidence, "unknown, not compliant") {
		t.Fatalf("expected unknown-state finding, got %+v", f)
	}
	// Cannot run (module absent / not elevated): unknown, never compliant.
	env = fixtureWindowsEnv(map[string]string{})
	f = env.checkBitLocker(context.Background())
	if f == nil || f.Severity != "medium" || !strings.Contains(f.Title, "could not be verified") ||
		!strings.Contains(f.Evidence, "unknown, not compliant") {
		t.Fatalf("expected unknown-state finding when the command fails, got %+v", f)
	}
	// Unparseable output: unknown, never compliant.
	env = fixtureWindowsEnv(map[string]string{bitlockerCmdKey: "unexpected output\n"})
	f = env.checkBitLocker(context.Background())
	if f == nil || !strings.Contains(f.Title, "could not be verified") {
		t.Fatalf("expected unknown-state finding for unparseable output, got %+v", f)
	}
}
