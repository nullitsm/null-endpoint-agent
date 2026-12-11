# null-endpoint-agent

The NULL ITSM endpoint agent (Go). It enrolls a device with a one-time
enrollment token, then reports heartbeats and real inventory to the NULL
backend and executes allowlisted jobs. Implements
[API_CONTRACT.md §9](https://github.com/nullitsm/null-itsm-api/blob/main/docs/API_CONTRACT.md)
(`null-itsm-api/docs/API_CONTRACT.md`, lines 912-1041).

**Real data only.** The agent never invents inventory, scan results, or
findings: it reports only what the device actually observed. An empty
scan result is a valid honest result. NULL branding only, never NEXUS.

## What it does

| Area | Behaviour |
|---|---|
| Enroll | `POST /api/v1/agents/enroll` with a one-time token; stores the returned `device_token` in `credentials.json` (0600), never in logs or config |
| Auth | Every agent call sends `X-Device-Id` + `X-Device-Token`. No user Bearer token. A 401 means revoked: the agent stops and prints `unenrolled` (exit code 3) |
| Heartbeat | `POST .../heartbeat` at start and every 30 minutes; response `pending_jobs` drives job polling |
| Inventory | `POST .../inventory` on enrollment, on start, and at most hourly. Exactly the six sections the backend accepts (`collected_at`, `os`, `hardware`, `network`, `software`, `services`); anything else is rejected server-side |
| Jobs | `GET .../jobs/next` after each heartbeat; results via `POST .../jobs/{job_id}/result` with `succeeded` / `failed` / `rejected` |
| Updates | `GET /api/v1/agents/updates/check`; manifest-signed offers only (see Signed updates below). Nothing is installed unless offered through this endpoint and verified against a key embedded in the binary |

## Job allowlist (hard rule)

Only these types ever execute: `patch_scan`, `inventory_refresh`,
`config_apply`, `patch_deploy`, `app_deploy`, `diagnostics`,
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
  **Known contract gap:** the backend currently issues this job with
  only `{"patch_id": "<uuid>"}` and no package name, KB, or title, and
  the agent has no patch-lookup endpoint it may call. A UUID cannot be
  resolved to an installable package, so a payload with only `patch_id`
  is reported `failed` with a detail explaining that, and nothing is
  installed. If the payload also carries a validated `package` /
  `package_name`, that exact package is installed. The backend should
  enrich the payload (package name / KB / title) for this job type to
  become executable. Windows cannot install a KB from this payload at
  all (it needs the update file) and reports `failed` with that detail.
- **vuln_scan**: lightweight real local checks only, see
  [`docs/VULN_CHECKS.md`](docs/VULN_CHECKS.md). Output
  `{"results": [{host, cve_id?, plugin_name?, plugin_output?, severity}]}`.
  v0.1.0 reports **no CVE findings**: distro package versions carry
  backported fixes an upstream version comparison cannot see, so
  mapping a version to a CVE would fabricate findings on patched hosts.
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
go test ./...            # 52 tests, all against a local mock HTTP server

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
- `update_pubkey.b64` (dev only): base64 Ed25519 public key honored
  ONLY with `--allow-dev-update-key` against a loopback server. It is
  not a trust root in production; release keys are embedded in the
  binary.
- `update_state.json`: last accepted release version/released_at
  (anti-rollback record)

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
- `internal/update/`: signed-manifest verification (embedded keyring),
  streaming exact-size/SHA-256 staging, .prev + marker install
- `internal/agent/`: run loop (heartbeat / inventory / jobs / updates)

## Status / not yet done

- No live-backend end-to-end run yet: the local backend was not running
  on port 8001 during this build, so enrollment/heartbeat/jobs were
  verified against a mock HTTP server in the tests (including a full
  `RunOnce` cycle with a real `apt` patch scan on this VM). A separate
  testing pass should do the live-backend E2E.
- `patch_deploy` with a bare `patch_id` cannot install anything (see
  the contract gap above); needs the backend to enrich the payload.
- macOS (`softwareupdate`, `brew`) and Windows (UpdateSearcher COM,
  `wmic`, `sc query`) paths are implemented but **untested on real
  macOS/Windows hosts**; only their parsers have unit tests (fixtures).
  The same applies to the macOS/Windows `config_apply` primitives
  (socketfilterfw, defaults, netsh, registry).
- No installer / service unit yet (systemd, launchd, Windows Service):
  the agent runs in the foreground today.
- Update install replaces the running binary and exits; a supervisor
  (systemd/launchd) is needed to restart it. There is no automatic
  rollback: the previous binary is kept as `null-agent.prev` with an
  update-pending marker, and restoring it is an operator action.

## Signed updates

Self-update is opt-in (`--allow-self-update`) and fails closed. The
server offers a signed manifest (`null-agent-release-v1`, binding
version/os/arch/sha256/size_bytes/released_at/expires_at/signing_kid);
the agent verifies it against a release public key EMBEDDED in the
binary before downloading, refuses unsigned/unknown-kid/placeholder/
platform-mismatched/downgrade/expired offers, streams the download
checking exact size and SHA-256 against the manifest, then installs
keeping `null-agent.prev` plus an update-pending marker that is
self-checked on next start.

The embedded keyring currently contains a clearly marked
PLACEHOLDER/TEST key only, so no real update installs until the
operator release public key is embedded in a new build (the private
key stays operator-held, never on the API host; the API verifies with
public keys only). Register releases with the API repo's
`scripts/register_agent_release.py` using GOOS/GOARCH names
(`linux`/`darwin`/`windows`, `amd64`/`arm64`).
