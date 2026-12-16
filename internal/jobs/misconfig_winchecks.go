package jobs

// Windows misconfiguration checks.
//
// This file has NO build tag on purpose: the check logic and its
// parsers are pure functions over command output, so they compile and
// are unit-tested on Linux with fixture output. They only RUN on
// Windows (RunMisconfigScan dispatches on runtime.GOOS).
import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// windowsMisconfigChecks returns the Windows misconfiguration checks.
//
// Each check runs a read-only command (reg query, netsh, PowerShell)
// and parses its output. The command runner is injectable so the
// parsers are unit-testable with fixtures on any OS; on non-Windows
// hosts these checks never run (see RunMisconfigScan).
func windowsMisconfigChecks() []misconfigCheck {
	env := defaultWindowsEnv()
	return []misconfigCheck{
		{"win-ntlm-v1-allowed", func(ctx context.Context) *MisconfigFinding { return env.checkNTLM(ctx) }},
		{"win-rdp-saved-credentials-allowed", func(ctx context.Context) *MisconfigFinding { return env.checkRDPSavedCredentials(ctx) }},
		{"win-firewall-disabled", func(ctx context.Context) *MisconfigFinding { return env.checkFirewall(ctx) }},
		{"win-usb-storage-enabled", func(ctx context.Context) *MisconfigFinding { return env.checkUSBStorage(ctx) }},
		{"win-kerberos-weak-encryption", func(ctx context.Context) *MisconfigFinding { return env.checkKerberosEncryption(ctx) }},
		{"win-smbv1-enabled", func(ctx context.Context) *MisconfigFinding { return env.checkSMBv1(ctx) }},
		{"win-chrome-safebrowsing-off", func(ctx context.Context) *MisconfigFinding { return env.checkChromeSafeBrowsing(ctx) }},
		{"win-bitlocker-not-enabled", func(ctx context.Context) *MisconfigFinding { return env.checkBitLocker(ctx) }},
	}
}

// windowsEnv bundles the OS interactions the Windows checks need.
type windowsEnv struct {
	// run executes a command and returns its combined stdout.
	run func(ctx context.Context, name string, args ...string) (string, error)
}

func defaultWindowsEnv() *windowsEnv {
	return &windowsEnv{
		run: func(ctx context.Context, name string, args ...string) (string, error) {
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, name, args...).Output()
			return string(out), err
		},
	}
}

func winFinding(checkID, title, severity, category, evidence, remediation string) *MisconfigFinding {
	return &MisconfigFinding{
		CheckID:     checkID,
		Title:       title,
		Severity:    severity,
		Category:    category,
		OSFamily:    "windows",
		Evidence:    evidence,
		Remediation: remediation,
	}
}

// --- registry helpers ------------------------------------------------------

// regQuery runs `reg query <key> /v <name>` and parses the REG_DWORD
// value. ok is false when the value is absent (reg.exe exits 1).
func (e *windowsEnv) regQuery(ctx context.Context, key, name string) (uint32, bool) {
	out, err := e.run(ctx, "reg", "query", key, "/v", name)
	if err != nil {
		return 0, false
	}
	return parseRegDword(out, name)
}

// parseRegDword parses reg.exe output such as:
// "    LmCompatibilityLevel    REG_DWORD    0x3"
// Returns ok=false when the value line is absent or unparseable.
func parseRegDword(out, name string) (uint32, bool) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 3 || fields[0] != name {
			continue
		}
		if fields[1] != "REG_DWORD" {
			continue
		}
		v := strings.TrimPrefix(fields[2], "0x")
		n, err := strconv.ParseUint(v, 16, 32)
		if err != nil {
			return 0, false
		}
		return uint32(n), true
	}
	return 0, false
}

// --- NTLM ------------------------------------------------------------------

// checkNTLM flags LmCompatibilityLevel below 5: levels 0-4 still send
// or accept LM / NTLMv1 responses. Level 5 (NTLMv2 only, refuse LM
// and NTLM) is the secure setting. When the value is absent, the
// Windows default (3) still accepts NTLMv1 responses: medium.
func (e *windowsEnv) checkNTLM(ctx context.Context) *MisconfigFinding {
	val, ok := e.regQuery(ctx, `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`, "LmCompatibilityLevel")
	if !ok {
		return winFinding("win-ntlm-v1-allowed", "NTLM authentication level is not hardened", "medium",
			"authentication", "LmCompatibilityLevel is not set; the Windows default (level 3) still accepts LM and NTLMv1 responses",
			"Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel to 5 (Send NTLMv2 response only, refuse LM and NTLM) via Group Policy or registry, then reboot.")
	}
	if val >= 5 {
		return nil
	}
	return winFinding("win-ntlm-v1-allowed", "NTLMv1 authentication is permitted", "high",
		"authentication", fmt.Sprintf("LmCompatibilityLevel is %d (below 5); LM and NTLMv1 responses are accepted", val),
		"Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel to 5 (Send NTLMv2 response only, refuse LM and NTLM) via Group Policy or registry, then reboot.")
}

// --- saved RDP passwords ----------------------------------------------------

// checkRDPSavedCredentials flags the Terminal Services policy that
// allows RDP passwords to be saved on the client. When
// DisablePasswordSaving is 1, saved passwords are blocked (pass).
// When 0 or absent, any saved RDP credential can be reused by anyone
// with access to the signed-in session.
func (e *windowsEnv) checkRDPSavedCredentials(ctx context.Context) *MisconfigFinding {
	val, ok := e.regQuery(ctx, `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`, "DisablePasswordSaving")
	if ok && val == 1 {
		return nil
	}
	evidence := "DisablePasswordSaving is not set; saving RDP passwords is allowed by default"
	if ok {
		evidence = fmt.Sprintf("DisablePasswordSaving is %d; saving RDP passwords is allowed", val)
	}
	return winFinding("win-rdp-saved-credentials-allowed", "Saving RDP passwords is allowed", "medium",
		"authentication", evidence,
		"Enable 'Do not allow passwords to be saved' (Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Connection Client) and clear already-saved RDP credentials with cmdkey /delete.")
}

// --- firewall ---------------------------------------------------------------

// checkFirewall parses `netsh advfirewall show allprofiles state` and
// flags any profile whose State is OFF.
func (e *windowsEnv) checkFirewall(ctx context.Context) *MisconfigFinding {
	out, err := e.run(ctx, "netsh", "advfirewall", "show", "allprofiles", "state")
	if err != nil {
		return nil // Cannot determine: do not invent a finding.
	}
	off := parseNetshFirewallOff(out)
	if len(off) == 0 {
		return nil
	}
	return winFinding("win-firewall-disabled", "Windows Firewall is disabled on one or more profiles", "high",
		"firewall", "Firewall OFF for profile(s): "+strings.Join(off, ", "),
		"Enable Windows Firewall on all profiles (Domain, Private, Public) with netsh advfirewall set allprofiles state on, and allow only required inbound rules.")
}

// parseNetshFirewallOff returns the names of profiles whose State is
// OFF in netsh advfirewall output. Output looks like:
//
//	Domain Profile Settings:
//	----------------------------------------------------------------------
//	State                                 OFF
func parseNetshFirewallOff(out string) []string {
	off := []string{}
	profile := ""
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasSuffix(trimmed, "Profile Settings:") {
			profile = strings.TrimSuffix(trimmed, " Profile Settings:")
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 2 && fields[0] == "State" && strings.EqualFold(fields[1], "OFF") && profile != "" {
			off = append(off, profile)
		}
	}
	return off
}

// --- USB storage ------------------------------------------------------------

// checkUSBStorage flags the USBSTOR driver being startable (Start !=
// 4). Start=4 disables USB mass storage; 3 (manual) means any USB
// stick can be mounted and exfiltrate data.
func (e *windowsEnv) checkUSBStorage(ctx context.Context) *MisconfigFinding {
	val, ok := e.regQuery(ctx, `HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR`, "Start")
	if !ok {
		return nil // Cannot determine: do not invent a finding.
	}
	if val == 4 {
		return nil
	}
	return winFinding("win-usb-storage-enabled", "USB mass storage devices are permitted", "medium",
		"device-control", fmt.Sprintf("USBSTOR Start is %d (4 disables USB storage); removable storage can be mounted", val),
		"Set HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR\\Start to 4 (Disabled) via Group Policy device-control settings, and approve only trusted devices where business need exists.")
}

// --- Kerberos encryption ----------------------------------------------------

// Kerberos SupportedEncryptionTypes bits (MS-KILE): 0x1 DES-CBC-CRC,
// 0x2 DES-CBC-MD5, 0x4 RC4-HMAC-MD5, 0x8 AES128, 0x10 AES256,
// 0x18 AES128+AES256 (future 0x20 AES256-SHA1).
const (
	kerbDESCRC = 0x1
	kerbDESMD5 = 0x2
	kerbRC4    = 0x4
)

// checkKerberosEncryption flags DES or RC4 bits in the Kerberos
// SupportedEncryptionTypes policy. When the value is absent, Windows
// defaults permit RC4-HMAC-MD5: medium.
func (e *windowsEnv) checkKerberosEncryption(ctx context.Context) *MisconfigFinding {
	val, ok := e.regQuery(ctx, `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters`, "SupportedEncryptionTypes")
	if !ok {
		return winFinding("win-kerberos-weak-encryption", "Kerberos encryption types are not restricted", "medium",
			"authentication", "SupportedEncryptionTypes is not set; the Windows default permits RC4-HMAC-MD5 for Kerberos",
			"Set SupportedEncryptionTypes to 0x18 (AES128 + AES256 only) via Group Policy (Computer Configuration > Policies > Windows Settings > Security Settings > Local Policies > Security Options > Network security: Configure encryption types allowed for Kerberos).")
	}
	weak := []string{}
	if val&kerbDESCRC != 0 || val&kerbDESMD5 != 0 {
		weak = append(weak, "DES")
	}
	if val&kerbRC4 != 0 {
		weak = append(weak, "RC4-HMAC-MD5")
	}
	if len(weak) == 0 {
		return nil
	}
	return winFinding("win-kerberos-weak-encryption", "Kerberos permits weak encryption (DES/RC4)", "high",
		"authentication", fmt.Sprintf("SupportedEncryptionTypes is 0x%x and includes weak type(s): %s", val, strings.Join(weak, ", ")),
		"Set SupportedEncryptionTypes to 0x18 (AES128 + AES256 only) via Group Policy and reset the krbtgt password twice to flush RC4-derived tickets.")
}

// --- SMBv1 ------------------------------------------------------------------

// checkSMBv1 flags the SMB1Protocol optional feature being Enabled.
// SMBv1 is deprecated and was the vector for WannaCry/EternalBlue.
func (e *windowsEnv) checkSMBv1(ctx context.Context) *MisconfigFinding {
	out, err := e.run(ctx, "powershell", "-NoProfile", "-Command",
		"(Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State")
	if err != nil {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(out), "Enabled") {
		return winFinding("win-smbv1-enabled", "SMBv1 protocol is enabled", "high",
			"network-exposure", "Get-WindowsOptionalFeature reports SMB1Protocol State: Enabled",
			"Disable SMBv1 with Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol and reboot; confirm no legacy device still requires SMBv1 first.")
	}
	return nil
}

// --- Chrome -----------------------------------------------------------------

// checkChromeSafeBrowsing flags Chrome's Safe Browsing protection
// being explicitly disabled by policy (SafeBrowsingProtectionLevel
// 0). Absence of the policy means Chrome's own default (standard
// protection): not flagged.
func (e *windowsEnv) checkChromeSafeBrowsing(ctx context.Context) *MisconfigFinding {
	val, ok := e.regQuery(ctx, `HKLM\SOFTWARE\Policies\Google\Chrome`, "SafeBrowsingProtectionLevel")
	if !ok || val != 0 {
		return nil
	}
	return winFinding("win-chrome-safebrowsing-off", "Chrome Safe Browsing is disabled by policy", "low",
		"browser", "Chrome policy SafeBrowsingProtectionLevel is 0 (no protection)",
		"Set Chrome policy SafeBrowsingProtectionLevel to 1 (standard) or 2 (enhanced) via Group Policy or registry.")
}

// --- BitLocker ---------------------------------------------------------------

// bitlockerVolume is one volume from Get-BitLockerVolume.
type bitlockerVolume struct {
	mountPoint string
	// volumeStatus: FullyDecrypted | EncryptionInProgress |
	// FullyEncrypted | DecryptionInProgress | EncryptionPaused |
	// DecryptionPaused (Get-BitLockerVolume VolumeStatus enum names).
	volumeStatus string
	// protectionStatus: On | Off | Unknown.
	protectionStatus string
	// encryptionPercentage is -1 when the value did not parse.
	encryptionPercentage int
}

// parseBitLockerVolumes parses the pipe-delimited lines the check's
// PowerShell command prints, one per volume:
// "C:|FullyEncrypted|On|100". ok is false when no line parses, so
// empty or garbled output is unknown, never compliant.
func parseBitLockerVolumes(out string) ([]bitlockerVolume, bool) {
	volumes := []bitlockerVolume{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Split(strings.TrimSpace(line), "|")
		if len(fields) != 4 || fields[0] == "" || fields[1] == "" || fields[2] == "" {
			continue
		}
		pct, err := strconv.Atoi(strings.TrimSpace(fields[3]))
		if err != nil {
			pct = -1
		}
		volumes = append(volumes, bitlockerVolume{
			mountPoint:           strings.TrimSpace(fields[0]),
			volumeStatus:         strings.TrimSpace(fields[1]),
			protectionStatus:     strings.TrimSpace(fields[2]),
			encryptionPercentage: pct,
		})
	}
	return volumes, len(volumes) > 0
}

// checkBitLocker flags any volume Get-BitLockerVolume reports as not
// fully encrypted with protection on: fully decrypted, decryption in
// progress or paused, or encrypted with protection off or suspended
// (a clear key leaves the data readable). Encryption still in
// progress is a medium finding until it completes. Detection only:
// NULL does not enable BitLocker or manage recovery keys, and this
// check has no deployable setting. When the command cannot run
// (the BitLocker module is absent on Windows Home, or the agent is
// not elevated) or its output cannot be parsed, the state is
// reported as unknown with a "could not be verified" finding, never
// as compliant.
func (e *windowsEnv) checkBitLocker(ctx context.Context) *MisconfigFinding {
	const remediation = "Enable BitLocker on the listed volume(s) via Settings, Group Policy, or your management tool (MBAM, Intune, or similar), and escrow the recovery keys in your existing key-management system (for example Active Directory or Microsoft Entra ID). NULL only detects this state; it does not enable BitLocker or manage recovery keys."
	out, err := e.run(ctx, "powershell", "-NoProfile", "-Command",
		`Get-BitLockerVolume | ForEach-Object { "$($_.MountPoint)|$($_.VolumeStatus)|$($_.ProtectionStatus)|$($_.EncryptionPercentage)" }`)
	if err != nil {
		return winFinding("win-bitlocker-not-enabled", "BitLocker state could not be verified", "medium",
			"data-security", "Get-BitLockerVolume could not be run ("+firstLine(err.Error())+"); whether BitLocker is on is unknown, not compliant. The BitLocker PowerShell module is absent on Windows Home and the query requires an elevated agent",
			"Run Get-BitLockerVolume or manage-bde -status from an elevated shell to confirm the BitLocker state. "+remediation)
	}
	volumes, ok := parseBitLockerVolumes(out)
	if !ok {
		return winFinding("win-bitlocker-not-enabled", "BitLocker state could not be verified", "medium",
			"data-security", "Get-BitLockerVolume output could not be parsed; whether BitLocker is on is unknown, not compliant",
			"Run Get-BitLockerVolume or manage-bde -status from an elevated shell to confirm the BitLocker state. "+remediation)
	}
	unprotected := []string{}
	inProgress := []string{}
	unknown := []string{}
	for _, v := range volumes {
		detail := fmt.Sprintf("%s: VolumeStatus %s, ProtectionStatus %s", v.mountPoint, v.volumeStatus, v.protectionStatus)
		if v.encryptionPercentage >= 0 {
			detail += fmt.Sprintf(", %d%% encrypted", v.encryptionPercentage)
		}
		switch {
		case strings.EqualFold(v.volumeStatus, "FullyEncrypted") && strings.EqualFold(v.protectionStatus, "On"):
			// Encrypted and protected: pass for this volume.
		case strings.EqualFold(v.volumeStatus, "EncryptionInProgress") && strings.EqualFold(v.protectionStatus, "On"):
			inProgress = append(inProgress, detail)
		case strings.EqualFold(v.protectionStatus, "Unknown"):
			unknown = append(unknown, detail)
		default:
			unprotected = append(unprotected, detail)
		}
	}
	if len(unprotected) > 0 {
		return winFinding("win-bitlocker-not-enabled", "BitLocker is not protecting one or more volumes", "high",
			"data-security", "Get-BitLockerVolume reports: "+strings.Join(unprotected, "; "),
			remediation)
	}
	if len(inProgress) > 0 {
		return winFinding("win-bitlocker-not-enabled", "BitLocker encryption is still in progress", "medium",
			"data-security", "Get-BitLockerVolume reports encryption is not complete: "+strings.Join(inProgress, "; "),
			"Leave the device powered until BitLocker encryption completes, then rescan. "+remediation)
	}
	if len(unknown) > 0 {
		return winFinding("win-bitlocker-not-enabled", "BitLocker state could not be verified", "medium",
			"data-security", "Get-BitLockerVolume reports an unknown protection state: "+strings.Join(unknown, "; ")+"; whether BitLocker is protecting the volume is unknown, not compliant",
			"Run Get-BitLockerVolume or manage-bde -status from an elevated shell to confirm the BitLocker state. "+remediation)
	}
	return nil
}
