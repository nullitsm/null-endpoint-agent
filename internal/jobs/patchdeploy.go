package jobs

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// PatchDeployOutput is the patch_deploy job output
// (agent_service.py: {"patch_id": str, "status": "installed" | "failed",
// "detail"?: str}). The server handler requires patch_id to be a UUID
// and status to be "installed" or "failed".
type PatchDeployOutput struct {
	PatchID string `json:"patch_id"`
	Status  string `json:"status"`
	Detail  string `json:"detail,omitempty"`
}

// DeployPatch installs the patch named in the payload.
//
// Contract (fixed by the backend, Dec 2026): the backend enriches
// patch_deploy jobs with the installable package name
// ("package"/"package_name", and a Windows "kb_id" when known) in
// app.services.patching_service._build_deploy_payload, so the agent
// installs exactly that package through the OS package manager.
//
// A payload carrying ONLY {"patch_id": "<uuid>"} still cannot be
// resolved: a UUID names no installable package, there is no
// patch-lookup endpoint, and guessing would be fabrication. Such a
// job is reported "failed" with an explanatory detail and installs
// nothing.
func DeployPatch(ctx context.Context, payload map[string]interface{}) (*PatchDeployOutput, error) {
	patchID := payloadString(payload, "patch_id")
	if patchID == "" {
		return nil, fmt.Errorf("patch_deploy payload has no patch_id")
	}
	pkg := payloadString(payload, "package", "package_name")
	kbID := payloadString(payload, "kb_id")

	switch runtime.GOOS {
	case "linux":
		if pkg == "" {
			return &PatchDeployOutput{
				PatchID: patchID,
				Status:  "failed",
				Detail: "patch_id " + patchID + " cannot be resolved to an installable package: " +
					"the server sends only the patch UUID and the agent has no patch-lookup endpoint; " +
					"no package was installed",
			}, fmt.Errorf("patch %s cannot be resolved to a package name", patchID)
		}
		return deployLinuxPackage(ctx, patchID, pkg)
	case "darwin":
		if pkg == "" {
			return &PatchDeployOutput{
				PatchID: patchID,
				Status:  "failed",
				Detail: "patch_id " + patchID + " cannot be resolved to an installable package: " +
					"the server sends only the patch UUID and the agent has no patch-lookup endpoint; " +
					"no package was installed",
			}, fmt.Errorf("patch %s cannot be resolved to a package name", patchID)
		}
		return deployDarwinPackage(ctx, patchID, pkg)
	case "windows":
		_ = kbID
		return &PatchDeployOutput{
			PatchID: patchID,
			Status:  "failed",
			Detail: "patch_id " + patchID + " cannot be installed on Windows from this payload: " +
				"installing a KB requires the update file, which the job payload does not carry; " +
				"no update was installed",
		}, fmt.Errorf("patch %s cannot be installed on Windows from this payload", patchID)
	default:
		return &PatchDeployOutput{
			PatchID: patchID,
			Status:  "failed",
			Detail:  "patch_deploy not supported on " + runtime.GOOS,
		}, fmt.Errorf("patch_deploy not supported on %s", runtime.GOOS)
	}
}

// deployLinuxPackage upgrades exactly one package via apt (or dnf).
// The package name was validated by Validate; it is passed as a single
// argv element, never through a shell. After a successful install the
// package is verified as actually installed (apt-get --only-upgrade
// exits 0 even for a package that is not installed at all, which must
// not be reported as "installed").
func deployLinuxPackage(ctx context.Context, patchID, pkg string) (*PatchDeployOutput, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	var cmd *exec.Cmd
	var tool string
	if _, err := exec.LookPath("apt-get"); err == nil {
		tool = "apt-get"
		cmd = exec.CommandContext(ctx, "apt-get", "install", "-y", "--only-upgrade", pkg)
	} else if _, err := exec.LookPath("dnf"); err == nil {
		tool = "dnf"
		cmd = exec.CommandContext(ctx, "dnf", "install", "-y", pkg)
	} else {
		return &PatchDeployOutput{
			PatchID: patchID,
			Status:  "failed",
			Detail:  "no supported package manager found (looked for apt-get, dnf)",
		}, fmt.Errorf("no supported package manager found")
	}
	out, err := cmd.CombinedOutput()
	tail := lastLines(string(out), 5)
	if err != nil {
		return &PatchDeployOutput{
			PatchID: patchID,
			Status:  "failed",
			Detail:  tool + " install failed for package " + pkg + ": " + strings.TrimSpace(tail),
		}, fmt.Errorf("%s install failed for package %s", tool, pkg)
	}
	if ver, ok := installedPackageVersion(ctx, tool, pkg); !ok {
		return &PatchDeployOutput{
			PatchID: patchID,
			Status:  "failed",
			Detail:  tool + " reported success for package " + pkg + " but the package is not installed afterwards; no package was installed",
		}, fmt.Errorf("%s reported success for package %s but it is not installed", tool, pkg)
	} else {
		return &PatchDeployOutput{
			PatchID: patchID,
			Status:  "installed",
			Detail:  "package " + pkg + " installed/upgraded via " + tool + " (installed version " + ver + ")",
		}, nil
	}
}

// installedPackageVersion reports the installed version of pkg, or
// ("", false) when it is not installed. Queries only, installs
// nothing; the package name is a single argv element, never a shell
// string.
func installedPackageVersion(ctx context.Context, tool, pkg string) (string, bool) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch tool {
	case "apt-get":
		// Status first: a removed package with leftover config files
		// still answers dpkg-query, so version alone cannot prove
		// installed (or, for uninstall, removed).
		cmd = exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", pkg)
	case "dnf":
		cmd = exec.CommandContext(ctx, "rpm", "-q", "--queryformat", "%{VERSION}-%{RELEASE}", pkg)
	default:
		return "", false
	}
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	fields := strings.Fields(strings.TrimSpace(string(out)))
	if tool == "apt-get" {
		if len(fields) < 2 || fields[0] != "installed" {
			return "", false
		}
		return fields[1], true
	}
	if len(fields) == 0 {
		return "", false
	}
	return fields[0], true
}

// deployDarwinPackage upgrades one Homebrew formula. macOS system
// updates (softwareupdate) install by label, not by package name, so
// only a brew package can be deployed this way.
func deployDarwinPackage(ctx context.Context, patchID, pkg string) (*PatchDeployOutput, error) {
	if _, err := exec.LookPath("brew"); err != nil {
		return &PatchDeployOutput{
			PatchID: patchID,
			Status:  "failed",
			Detail:  "Homebrew is not installed; cannot install package " + pkg,
		}, fmt.Errorf("Homebrew is not installed")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "brew", "upgrade", pkg)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return &PatchDeployOutput{
			PatchID: patchID,
			Status:  "failed",
			Detail:  "brew upgrade failed for package " + pkg + ": " + strings.TrimSpace(lastLines(string(out), 5)),
		}, fmt.Errorf("brew upgrade failed for package %s", pkg)
	}
	return &PatchDeployOutput{
		PatchID: patchID,
		Status:  "installed",
		Detail:  "package " + pkg + " upgraded via Homebrew",
	}, nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
