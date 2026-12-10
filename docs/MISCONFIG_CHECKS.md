# Misconfiguration checks (`misconfig_scan`)

Read-only, local configuration checks. Every check returns a finding
only when the host is actually misconfigured; a host that passes, or a
host where the checked software is not installed, produces no finding.
Nothing here changes the host. Enforcement is a server-side concept
("Deploy Secure Configuration"); the agent's `config_apply` job is
still a stub and reports failure honestly.

## Linux checks (verified on this VM)

| Check id | Severity | What it reads |
| --- | --- | --- |
| `linux-firewall-disabled` | high | `ufw status`, else `iptables -S INPUT`, else `nft list ruleset`; finding when the firewall is inactive, ACCEPT-all, empty, or no firewall tooling is installed |
| `linux-ssh-password-auth` | high | `/etc/ssh/sshd_config` + `sshd_config.d/*.conf`, last `PasswordAuthentication` wins; unset means the OpenSSH default (yes) and is flagged with that evidence |
| `linux-ssh-root-login` | high | Same files, `PermitRootLogin yes` only (the default `prohibit-password` is key-only root and passes) |
| `linux-unattended-upgrades-off` | medium | `/etc/apt/apt.conf.d/20auto-upgrades`, `APT::Periodic::Unattended-Upgrade "1"`; missing file or `"0"` is a finding; skipped on non-apt hosts |
| `linux-world-writable-sensitive` | high | Modes of `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`, `/etc/sudoers`, `/etc/ssh/ssh_host_*_key` |
| `linux-empty-password-accounts` | critical | Empty password field in `/etc/shadow` (locked `!`/`*` entries are not empty) |
| `linux-password-max-age` | medium | `PASS_MAX_DAYS` in `/etc/login.defs`; missing or > 90 is a finding |
| `linux-risky-listening-service` | medium | Listening sockets bound to `0.0.0.0`/`::` on risky ports (FTP 21, Telnet 23, RPC 111, NFS 2049, MySQL 3306, PostgreSQL 5432, Redis 6379, memcached 11211, MongoDB 27017, VNC 5900); localhost-only services are not flagged |
| `linux-webserver-info-disclosure` | low | Apache `ServerTokens` (must be `Prod`) and Nginx `server_tokens` (must be `off`); skipped when neither server is installed |

## Windows checks (fixture-tested only; NOT verified on real Windows)

| Check id | Severity | What it reads |
| --- | --- | --- |
| `win-ntlm-v1-allowed` | high (medium when unset) | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel`; < 5 permits LM/NTLMv1 |
| `win-rdp-saved-credentials-allowed` | medium | `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\DisablePasswordSaving`; 0 or unset allows saving RDP passwords |
| `win-firewall-disabled` | high | `netsh advfirewall show allprofiles state`; any profile OFF |
| `win-usb-storage-enabled` | medium | `HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR\Start`; anything but 4 (disabled) |
| `win-kerberos-weak-encryption` | high (medium when unset) | Kerberos `SupportedEncryptionTypes`; DES (0x1/0x2) or RC4 (0x4) bits set |
| `win-smbv1-enabled` | high | `(Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State` is `Enabled` |
| `win-chrome-safebrowsing-off` | low | Chrome policy `SafeBrowsingProtectionLevel` is 0; unset means Chrome's own default and is not flagged |

## Output shape

```json
{
  "hostname": "host",
  "os": "linux",
  "scanned_at": "2026-12-09T02:00:00Z",
  "checks_run": 9,
  "findings": [
    {
      "check_id": "linux-ssh-password-auth",
      "title": "SSH password authentication is enabled",
      "severity": "high",
      "category": "authentication",
      "os_family": "linux",
      "evidence": "PasswordAuthentication is not set in sshd_config; the OpenSSH default is yes",
      "remediation": "Set PasswordAuthentication no in /etc/ssh/sshd_config (and drop-ins) and restart sshd; ..."
    }
  ]
}
```

## Deploy mapping (server side)

`app/services/misconfig_service.py` maps these check ids to
`config_apply` settings. The agent implements `config_apply` for the
allowlisted settings (see `internal/jobs/configapply.go`): it applies
each setting and verifies it by reading the state back, and only a
verification scan can mark the finding verified. Mapped checks:
`linux-ssh-password-auth`, `linux-ssh-root-login`,
`linux-unattended-upgrades-off`, `win-firewall-disabled`. Checks with
no allowlisted primitive (`win-ntlm-v1-allowed`,
`win-usb-storage-enabled`, `win-kerberos-weak-encryption`,
`win-smbv1-enabled`) have no mapping and deploy returns 400.
