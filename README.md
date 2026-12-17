# null-endpoint-agent

The NULL ITSM endpoint agent (Go). It enrolls a device with a one-time
enrollment token, then reports heartbeats and real inventory to the NULL
backend and executes allowlisted jobs. Implements
[API_CONTRACT.md §9](https://github.com/nullitsm/null-itsm-api/blob/main/docs/API_CONTRACT.md)
(`null-itsm-api/docs/API_CONTRACT.md`, section 9).

**Real data only.** The agent never invents inventory, scan results, or
findings: it reports only what the device actually observed. An empty
scan result is a valid honest result. NULL branding only, never NEXUS.

## What it does

| Area | Behaviour |
|---|---|
| Enroll | `POST /api/v1/agents/enroll` with a one-time token; stores the returned `device_token` in `credentials.json` (0600), never in logs or config |
| Auth | Every agent call sends `X-Device-Id` + `X-Device-Token`. No user Bearer token. A 401 means revoked: the agent stops and prints `unenrolled` (exit code 3) |
| Heartbeat | `POST .../heartbeat` at start and every 30 minutes; response `pending_jobs` drives job polling. Carries an optional DEX-lite utilization sample (CPU, memory, fullest disk percent, and battery) measured at heartbeat time: Linux from `/proc/stat` over 250ms and `/proc/meminfo`, macOS from the second `top -l 2` sample and a documented vm_stat approximation, Windows from CIM `LoadPercentage` (instantaneous) and operating-system memory. Battery: macOS `pmset -g batt` plus `ioreg` health/cycles when reported, Linux `/sys/class/power_supply/BAT*`, Windows CIM `Win32_Battery`; a platform reporting no battery sends `battery_present: false`, never 0 percent, and health is sent only when the platform reports full-charge and design capacity. A metric that cannot be measured is omitted and named in `unsupported`, never sent as zero; when nothing can be measured the heartbeat carries no sample. Point samples on a 30-minute cadence, not a live feed |
| Inventory | `POST .../inventory` on enrollment, on start, and at most hourly. Exactly the sections the backend accepts (`collected_at`, `os`, `hardware`, `network`, `software`, `services`, `completeness`); anything else is rejected server-side. Software and services lists are capped at or below the backend ingest limit (5000 per section: Linux software 5000, macOS software 200, Windows software 500, services 500) and the `completeness` record states per section whether the list is complete, truncated (with the observed total when counted, unknown when only probed past the cap), or unavailable, so a capped list is never read as complete |
| Jobs | `GET .../jobs/next` after each heartbeat; results via `POST .../jobs/{job_id}/result` with `succeeded` / `failed` / `rejected` |
| Updates | `GET /api/v1/agents/updates/check`; a download is SHA-256 verified (and signature-verified when a signature is present) before anything is installed. Nothing is installed unless offered through this endpoint. The backend reports an update only when a newer active release with a stored, signed artifact exists for the agent OS and arch; otherwise it reports no update |

## EDR Phase 1 observe-only telemetry

Approved Dec 17, 2026. The agent runs a telemetry loop independent
of the 30-minute heartbeat: process and network snapshot diffs
every 15 seconds, scoped file metadata polling for Downloads plus
an optional validation test folder (`--edr-test-folder <dir>` or
`$NULL_AGENT_EDR_TEST_FOLDER`), batch upload every 60 seconds or at
200 queued events, batches capped at 500. Events spool locally in
`<config-dir>/edr/` (0700 directory, 0600 files, 5 MiB and 10000
event caps) with persisted sequence numbers and collector instance
id; when the cap forces old events out, a `collector_gap` event
with the dropped count and sequence range is emitted before the
next upload. Upload failures keep events spooled with exponential
backoff capped at five minutes; event ids and sequences are stable
so backend retries dedupe. Disable with `--no-edr` or
`$NULL_AGENT_EDR=off`. `run --once` also performs one collect and
upload pass for validation.

Privacy defaults are structural: no command lines, usernames, file
contents, keystrokes, screenshots, browser history, DNS contents,
or network payloads are collected, and the event schema has no
field for them. Executable paths and remote addresses are
collected; backend reads need `edr:read` and are audited. Newly
observed executables are SHA-256 hashed when readable, with signer
status on macOS via `codesign`; baseline snapshot hashing is
limited to user-writable paths to bound startup cost, and every
unhashed event states the reason. Watched-folder executable and
script files are hashed locally; contents never upload.

Observe only: the collector never kills a process, quarantines a
file, isolates the endpoint, or claims prevention, antivirus
protection, or a clean verdict. Snapshot polling can miss
short-lived processes and connections, and directory polling can
miss file changes between polls; both limits are labelled in the
backend and UI.

Platform validation: Linux is validated live against the local
backend. macOS is cross-compiled and fixture-tested; real Mac
validation is pending Miah running it on her MacBook Air, and no
claim is made until then. Windows collectors are parser
fixture-tested and labelled unverified until they run on a real
Windows endpoint. No Apple entitlement, sudo, or driver is used.

## Job allowlist (hard rule)

Only these types ever execute: `patch_scan`, `inventory_refresh`,
`config_apply`, `patch_deploy`, `app_deploy`, `app_uninstall`, `diagnostics`,
`vuln_scan`, `misconfig_scan`, `restart`, `shutdown`.
Any other type, any payload key outside the type's shape, any string
value containing shell metacharacters (`; & | $ \` ' " < > ( ) { } * ? ~ # !`
or control characters), an expired job, or a non-UUID id is **rejected**
with status `rejected` and never executed. Commands run as argument
lists, never through a shell.

## Job types

- **patch_scan**: real missing-patch scan for the host OS. Linux:
  `apt list --upgradable` (Debian/Ubuntu, read-only) or
  `dnf check-update` (RHEL/Fedora). macOS: `softwareupdate -l`.
  Windows: Windows Update Agent search (`IsInstalled=0`) via
  PowerShell/COM. Output
  `{"missing_patches": [{title, vendor?, kb_id?, severity, category?, cve_ids?, os_family?}], "scanned_at": iso}`.
  Severity is `"unknown"` when the package source does not report one;
  the agent does not guess. A stale apt cache (>24h) is noted in the
  output `note` field.
- **patch_deploy**: installs the patch named in the payload via the OS
  package manager (`apt-get install -y --only-upgrade <pkg>` /
  `dnf install -y <pkg>` / `brew upgrade <pkg>`). Output
  `{"patch_id": str, "status": "installed" | "failed", "detail"?: str}`.
  The backend enriches the payload from the patch record: `package`
  when an installable package name is known, plus `kb_id` and `title`
  when recorded. A payload with only `patch_id` (no package name)
  cannot be resolved to an installable package, so it is reported
  `failed` with a detail explaining that, and nothing is installed.
  When the payload carries a validated `package` / `package_name`,
  that exact package is installed. Windows cannot install a KB from
  this payload at all (it needs the update file) and reports `failed`
  with that detail.
- **vuln_scan**: lightweight real local checks only, see
  [`docs/VULN_CHECKS.md`](docs/VULN_CHECKS.md). Output
  `{"results": [{host, cve_id?, plugin_name?, plugin_output?, severity}]}`.
  v0.1.0 reports **no CVE findings**: distro package versions carry
  backported fixes an upstream version comparison cannot see, so
  mapping a version to a CVE would fabricate findings on patched hosts.
- **misconfig_scan**: real, local, read-only configuration checks
  (Linux, Windows, and macOS check lists in
  [`docs/MISCONFIG_CHECKS.md`](docs/MISCONFIG_CHECKS.md)). Each
  misconfiguration is reported as a finding with a stable check id,
  severity, evidence, and remediation; the scan changes nothing on
  the host. Output
  `{"hostname", "os", "scanned_at", "checks_run", "findings": [{check_id, title, severity, category, os_family, evidence, remediation}], "note"?}`.
  An empty findings list is an honest result, and an OS with no
  checks reports that in `note` with no findings. Encryption and
  USB posture checks are detection only: NULL enables nothing,
  manages no keys, and restricts no devices; a check that cannot
  run reports unknown, not compliant.
- **inventory_refresh**: re-collects and re-submits inventory.
- **restart / shutdown**: queue the OS restart/shutdown. They require
  the `--allow-power-actions` flag; without it the job is `rejected`,
  so a stray job can never reboot a machine during testing.
- **config_apply**: applies the allowlisted settings
  (`unattended_upgrades`, `ssh_password_authentication`,
  `ssh_permit_root_login`, `screen_lock_timeout_seconds`,
  `firewall_enabled`, `ip_forwarding`) through real OS primitives and
  verifies each one by reading the state back. A setting the host has
  no primitive for (e.g. firewall/screen lock on Linux) is reported
  `failed` with an honest reason, never as applied. Output
  `{"results": [{setting, applied, verified, detail}]}`.
- **app_deploy**: installs the application package named in the payload
  via the OS package manager (`apt-get`/`dnf` on Linux, `brew install`
  on macOS) and verifies the installed version afterwards. Output
  `{"app_package_id": str, "package": str, "status": "installed" |
  "failed", "installed_version"?: str, "detail"?: str}`. A payload with
  only `app_package_id` and no package name is reported `failed` and
  installs nothing. Windows cannot install from this payload (it
  needs the installer file) and reports `failed` with that detail.
- **app_uninstall**: removes the application package named in the
  payload via the OS package manager (`apt-get remove`/`dnf remove`
  on Linux, `brew uninstall` on macOS; remove, not purge, so
  configuration files stay) and verifies the package is no longer
  installed afterwards. A package that was not installed is reported
  `uninstalled` with that stated plainly. Output
  `{"app_package_id": str, "package": str, "status": "uninstalled" |
  "failed", "detail"?: str}`. Windows cannot remove from this payload
  and reports `failed` with that detail.
- **diagnostics**: gathers the real local facts the agent already
  collects for inventory (OS, hardware, network, software, services)
  and returns them as the job output. It runs no commands beyond what
  inventory collection already does. Output includes
  `software_count` and `service_count` plus the full lists.

## Build

Requires Go 1.23+. The VM has Go 1.23.4 at `~/workspace/go1.23.4`
if `go` is not on PATH:

```sh
export PATH=$HOME/workspace/go1.23.4/bin:$PATH
cd ~/workspace/null-endpoint-agent

go vet ./...
go test ./...            # 123 tests, all against a local mock HTTP server

# Linux (runs here)
go build -o null-agent-linux-amd64 .

# Cross-compile (builds verified; Windows/macOS binaries cannot run here)
GOOS=windows GOARCH=amd64 go build -o null-agent-windows-amd64.exe .
GOOS=darwin  GOARCH=amd64 go build -o null-agent-darwin-amd64 .
GOOS=darwin  GOARCH=arm64 go build -o null-agent-darwin-arm64 .
GOOS=linux   GOARCH=amd64 go build -o null-agent-linux-amd64 .
```

## Run

```sh
# Enroll (one-time token from an org admin, e.g. the Endpoints screen).
# Token may also come from $NULL_AGENT_ENROLLMENT_TOKEN.
./null-agent-linux-amd64 enroll --server https://null.example.com --token <enrollment-token>

# Run the agent (daemon loop: heartbeat every 30 min, inventory hourly).
./null-agent-linux-amd64 run --server https://null.example.com

# Single cycle, for testing:
./null-agent-linux-amd64 run --once

# Allow power jobs / self-update (both off by default):
./null-agent-linux-amd64 run --allow-power-actions --allow-self-update
```

Config and credentials live in the OS user config dir
(`~/.config/null-agent/` on Linux, `~/Library/Application Support/null-agent/`
on macOS, `%APPDATA%\null-agent\` on Windows), or
`$NULL_AGENT_CONFIG_DIR` / `--config-dir`:

- `config.json`: server URL, device id, organization id (0600, no secrets)
- `credentials.json`: device token only (0600)
- `update_pubkey.b64` (optional): base64 Ed25519 public key used to
  verify signed updates. If an update carries a signature and no key is
  configured, the update is refused.

Local development against a backend on this machine uses plain HTTP
only for loopback hosts (`http://127.0.0.1:8001`); plain HTTP to any
other host is refused.

## Layout

- `main.go`: CLI (`enroll`, `run`, `version`)
- `internal/client/`: agent API client (enroll, heartbeat, inventory,
  jobs, update check, download)
- `internal/config/`: config + 0600 credential storage
- `internal/collect/`: real inventory collection (Linux/macOS/Windows,
  build-tagged)
- `internal/jobs/`: job allowlist validation, patch scan/deploy,
  vuln scan, power actions
- `internal/update/`: SHA-256 + Ed25519 signature verification,
  verified install
- `internal/agent/`: run loop (heartbeat / inventory / jobs / updates)
- `internal/edr/`: observe-only EDR telemetry collector, spool, and
  platform snapshot collectors (Linux live, macOS and Windows
  fixture-tested, real-hardware validation pending as labelled)

## Status / not yet done

- No live-backend end-to-end run yet: the local backend was not running
  on port 8001 during this build, so enrollment/heartbeat/jobs were
  verified against a mock HTTP server in the tests (including a full
  `RunOnce` cycle with a real `apt` patch scan on this VM). A separate
  testing pass should do the live-backend E2E.
- `patch_deploy` with a bare `patch_id` and no enriched package name
  cannot install anything; the backend enriches the payload from the
  patch record when a package name is known, and a bare payload is
  reported `failed` honestly.
- macOS (`softwareupdate`, `brew`) and Windows (UpdateSearcher COM,
  `wmic`, `sc query`) paths are implemented but **untested on real
  macOS/Windows hosts**; only their parsers have unit tests (fixtures).
  The same applies to the macOS/Windows `config_apply` primitives
  (socketfilterfw, defaults, netsh, registry).
- No installer / service unit yet (systemd, launchd, Windows Service):
  the agent runs in the foreground today.
- Update install replaces the running binary and exits; a supervisor
  (systemd/launchd) is needed to restart it.
