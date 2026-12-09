# vuln_scan check list (v0.1.0)

`vuln_scan` runs lightweight **real local checks only**. Every result
is something the agent observed on the host. The list is intentionally
small and conservative: a check is only included when its conclusion
follows from observed facts, not from an unreliable version mapping.

## Checks performed

| Plugin | What is observed | When it fires | Severity |
|---|---|---|---|
| `os-eol` | OS release from `/etc/os-release` (Linux) or CIM `Version` (Windows), compared against the vendor-published end-of-life table in `vulnscan.go` (`osEOL`) | Installed release is past its EOL date (Ubuntu 18.04/20.04/21.04/21.10/22.10/23.04/23.10/24.10/25.04; Windows 10 22H2, Windows 11 21H2/22H2/23H2) | high |
| `python2-eol` | `python2` / `python2.7 --version` output | A Python 2 interpreter is present (EOL 2020-01-01) | medium |
| `openssl-eol` | `openssl version` output | OpenSSL 1.0.2 (EOL 2019-12-31) or 1.1.1 (EOL 2023-09-11) is installed | medium |
| `listening-port` | Listening TCP sockets (`ss -tln`, fallback `/proc/net/tcp{,6}`; `netstat -an` on macOS/Windows) | One result per distinct listening TCP port (deduplicated, sorted) | info |

macOS has no `os-eol` check: Apple publishes no fixed end-of-life
dates for macOS releases, so asserting one would be a guess.

## What is deliberately NOT reported

**No CVE findings in v0.1.0.** Distro packages carry backported
security fixes without bumping the upstream version (for example,
Ubuntu's `1:8.9p1-3ubuntu0.10` OpenSSH contains the regreSSHion fix
while `ssh -V` still reports `OpenSSH_8.9p1`). Comparing an observed
version string against an upstream CVE range would flag patched hosts
as vulnerable: fabricated findings. Until the agent can consult a
vulnerability feed that understands distro versioning (or the server
supplies one), `cve_id` is never populated.

An empty `results` list is a valid honest result: it means none of the
checks above fired on this host.

## Output shape

```json
{"results": [{"host": "hostname", "cve_id": "...", "plugin_name": "...", "plugin_output": "...", "severity": "info|low|medium|high|critical"}]}
```

`cve_id` is omitted when the check is not tied to a specific CVE.
The server's `apply_vuln_scan_result` handler consumes this shape
(`results` list required). When a job payload carries
`verify_finding_id`, the scan runs normally and the server correlates
the result (a finding is verified when its CVE is absent from the
results).
