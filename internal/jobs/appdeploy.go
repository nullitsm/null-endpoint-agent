package jobs

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// AppDeployOutput is the app_deploy job output
// (app_distribution_service.apply_app_deploy_result consumes it).
type AppDeployOutput struct {
	AppPackageID     string `json:"app_package_id"`
	Package          string `json:"package,omitempty"`
	Status           string `json:"status"` // installed | failed
	InstalledVersion string `json:"installed_version,omitempty"`
	Detail           string `json:"detail,omitempty"`
}

// DeployApp installs the application package named in the payload.
//
// The payload must carry the installable package name ("package" or
// "package_name") plus the "app_package_id" UUID that names the
// catalog row; a bare id alone cannot be resolved to anything
// installable, so such a job is reported "failed" and installs
// nothing. The package is installed through the OS package manager
// (apt/dnf on Linux, Homebrew on macOS) as a single argv element,
// never through a shell, and the install is verified by querying the
// installed version afterwards. Windows has no package manager path
// here: installing needs the installer file, which the payload does
// not carry, so it fails honestly.
func DeployApp(ctx context.Context, payload map[string]interface{}) (*AppDeployOutput, error) {
	appPackageID := payloadString(payload, "app_package_id")
	pkg := payloadString(payload, "package", "package_name")
	if pkg == "" {
		return &AppDeployOutput{
			AppPackageID: appPackageID,
			Status:       "failed",
			Detail: "app_package_id " + appPackageID + " cannot be resolved to an installable package: " +
				"the server sends only the package UUID and the agent has no package-lookup endpoint; " +
				"no package was installed",
		}, fmt.Errorf("app package %s cannot be resolved to a package name", appPackageID)
	}
	version, err := installPackage(ctx, pkg)
	if err != nil {
		return &AppDeployOutput{
			AppPackageID: appPackageID,
			Package:      pkg,
			Status:       "failed",
			Detail:       err.Error(),
		}, err
	}
	return &AppDeployOutput{
		AppPackageID:     appPackageID,
		Package:          pkg,
		Status:           "installed",
		InstalledVersion: version,
		Detail:           "package " + pkg + " installed/upgraded (installed version " + version + ")",
	}, nil
}

// installPackage installs exactly one package via the OS package
// manager and returns the installed version, verified afterwards.
// The package name was validated by Validate; it is passed as a
// single argv element, never through a shell.
func installPackage(ctx context.Context, pkg string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	switch runtime.GOOS {
	case "linux":
		var cmd *exec.Cmd
		var tool string
		if _, err := exec.LookPath("apt-get"); err == nil {
			tool = "apt-get"
			cmd = exec.CommandContext(ctx, "apt-get", "install", "-y", "--only-upgrade", pkg)
		} else if _, err := exec.LookPath("dnf"); err == nil {
			tool = "dnf"
			cmd = exec.CommandContext(ctx, "dnf", "install", "-y", pkg)
		} else {
			return "", fmt.Errorf("no supported package manager found (looked for apt-get, dnf)")
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("%s install failed for package %s: %s", tool, pkg, strings.TrimSpace(lastLines(string(out), 5)))
		}
		if ver, ok := installedPackageVersion(ctx, tool, pkg); !ok {
			return "", fmt.Errorf("%s reported success for package %s but it is not installed afterwards; no package was installed", tool, pkg)
		} else {
			return ver, nil
		}
	case "darwin":
		if _, err := exec.LookPath("brew"); err != nil {
			return "", fmt.Errorf("Homebrew is not installed; cannot install package %s", pkg)
		}
		cmd := exec.CommandContext(ctx, "brew", "install", pkg)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("brew install failed for package %s: %s", pkg, strings.TrimSpace(lastLines(string(out), 5)))
		}
		verify := exec.CommandContext(ctx, "brew", "list", "--versions", pkg)
		verOut, err := verify.Output()
		if err != nil {
			return "", fmt.Errorf("brew reported success for package %s but it is not installed afterwards; no package was installed", pkg)
		}
		fields := strings.Fields(strings.TrimSpace(string(verOut)))
		if len(fields) < 2 {
			return "", fmt.Errorf("brew reported success for package %s but the installed version could not be read", pkg)
		}
		return fields[1], nil
	case "windows":
		return "", fmt.Errorf("app_deploy not supported on Windows from this payload: installing a package requires the installer file, which the job payload does not carry; no package was installed")
	default:
		return "", fmt.Errorf("app_deploy not supported on %s", runtime.GOOS)
	}
}

// AppUninstallOutput is the app_uninstall job output
// (app_distribution_service.apply_app_uninstall_result consumes it).
type AppUninstallOutput struct {
	AppPackageID string `json:"app_package_id"`
	Package      string `json:"package,omitempty"`
	Status       string `json:"status"` // uninstalled | failed
	Detail       string `json:"detail,omitempty"`
}

// UninstallApp removes the application package named in the payload.
//
// Mirror of DeployApp: the payload must carry the package name plus
// the app_package_id UUID. Removal goes through the OS package
// manager (apt-get remove / dnf remove on Linux, brew uninstall on
// macOS) as a single argv element, never through a shell, and is
// verified afterwards by querying that the package is no longer
// installed. Configuration files are left in place (remove, not
// purge): uninstalling an application must not silently destroy its
// configuration. A package that was not installed to begin with is
// reported uninstalled with that stated plainly. Windows fails
// honestly, same as app_deploy.
func UninstallApp(ctx context.Context, payload map[string]interface{}) (*AppUninstallOutput, error) {
	appPackageID := payloadString(payload, "app_package_id")
	pkg := payloadString(payload, "package", "package_name")
	if pkg == "" {
		return &AppUninstallOutput{
			AppPackageID: appPackageID,
			Status:       "failed",
			Detail: "app_package_id " + appPackageID + " cannot be resolved to a package name: " +
				"the server sends only the package UUID and the agent has no package-lookup endpoint; " +
				"no package was removed",
		}, fmt.Errorf("app package %s cannot be resolved to a package name", appPackageID)
	}
	detail, err := removePackage(ctx, pkg)
	if err != nil {
		return &AppUninstallOutput{
			AppPackageID: appPackageID,
			Package:      pkg,
			Status:       "failed",
			Detail:       err.Error(),
		}, err
	}
	return &AppUninstallOutput{
		AppPackageID: appPackageID,
		Package:      pkg,
		Status:       "uninstalled",
		Detail:       detail,
	}, nil
}

// removePackage removes exactly one package via the OS package
// manager and verifies it is no longer installed afterwards. The
// package name was validated by Validate; it is passed as a single
// argv element, never through a shell.
func removePackage(ctx context.Context, pkg string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	switch runtime.GOOS {
	case "linux":
		var tool string
		if _, err := exec.LookPath("apt-get"); err == nil {
			tool = "apt-get"
		} else if _, err := exec.LookPath("dnf"); err == nil {
			tool = "dnf"
		} else {
			return "", fmt.Errorf("no supported package manager found (looked for apt-get, dnf)")
		}
		if _, installed := installedPackageVersion(ctx, tool, pkg); !installed {
			return "package " + pkg + " was not installed; nothing was removed", nil
		}
		cmd := exec.CommandContext(ctx, tool, "remove", "-y", pkg)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("%s remove failed for package %s: %s", tool, pkg, strings.TrimSpace(lastLines(string(out), 5)))
		}
		if _, installed := installedPackageVersion(ctx, tool, pkg); installed {
			return "", fmt.Errorf("%s reported success for package %s but it is still installed afterwards; no package was removed", tool, pkg)
		}
		return "package " + pkg + " removed and verified absent (configuration files left in place)", nil
	case "darwin":
		if _, err := exec.LookPath("brew"); err != nil {
			return "", fmt.Errorf("Homebrew is not installed; cannot remove package %s", pkg)
		}
		if err := exec.CommandContext(ctx, "brew", "list", "--versions", pkg).Run(); err != nil {
			return "package " + pkg + " was not installed; nothing was removed", nil
		}
		cmd := exec.CommandContext(ctx, "brew", "uninstall", pkg)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("brew uninstall failed for package %s: %s", pkg, strings.TrimSpace(lastLines(string(out), 5)))
		}
		if err := exec.CommandContext(ctx, "brew", "list", "--versions", pkg).Run(); err == nil {
			return "", fmt.Errorf("brew reported success for package %s but it is still installed afterwards; no package was removed", pkg)
		}
		return "package " + pkg + " removed and verified absent", nil
	case "windows":
		return "", fmt.Errorf("app_uninstall not supported on Windows from this payload: removing a package requires its uninstaller, which the job payload does not carry; no package was removed")
	default:
		return "", fmt.Errorf("app_uninstall not supported on %s", runtime.GOOS)
	}
}
