//go:build linux

package jobs

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

// scanPatchesLinux reads the local package-manager state.
//
// Debian/Ubuntu: `apt list --upgradable` (read-only; it does not install
// anything). RHEL/Fedora: `dnf check-update` (exit code 100 means
// updates are available, which is not an error here).
//
// The scan reflects the local package cache. When the cache is older
// than 24 hours the output carries a note saying so: a stale cache can
// under-report missing patches, and the server should know.
func scanPatches(ctx context.Context) ([]MissingPatch, string, error) {
	if _, err := exec.LookPath("apt"); err == nil {
		return scanApt(ctx)
	}
	if _, err := exec.LookPath("apt-get"); err == nil {
		return scanApt(ctx)
	}
	if _, err := exec.LookPath("dnf"); err == nil {
		return scanDnf(ctx)
	}
	return nil, "", errNoPackageManager
}

var errNoPackageManager = &scanError{"no supported package manager found (looked for apt, dnf)"}

// aptCacheNote reports when the apt cache was last refreshed.
func aptCacheNote() string {
	for _, p := range []string{
		"/var/lib/apt/periodic/update-success-stamp",
		"/var/cache/apt/pkgcache.bin",
	} {
		if st, err := os.Stat(p); err == nil {
			age := time.Since(st.ModTime())
			if age > 24*time.Hour {
				return "package cache last refreshed " + st.ModTime().UTC().Format(time.RFC3339) +
					" (" + age.Round(time.Hour).String() + " ago); results may be incomplete until the cache is refreshed"
			}
			return ""
		}
	}
	return ""
}

func scanApt(ctx context.Context) ([]MissingPatch, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "apt", "list", "--upgradable")
	out, err := cmd.Output()
	if err != nil {
		// Fall back to the simulation form, which works on older apt.
		ctx2, cancel2 := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel2()
		cmd2 := exec.CommandContext(ctx2, "apt-get", "-s", "upgrade")
		out2, err2 := cmd2.Output()
		if err2 != nil {
			return nil, "", &scanError{"apt list --upgradable failed: " + err.Error()}
		}
		return parseAptGetSimulate(string(out2)), aptCacheNote(), nil
	}
	return parseAptListUpgradable(string(out)), aptCacheNote(), nil
}

// parseAptListUpgradable parses `apt list --upgradable` output.
// Lines look like:
// "openssl/noble-updates 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.17]"
// The first "Listing..." line is skipped.
func parseAptListUpgradable(out string) []MissingPatch {
	patches := []MissingPatch{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Listing") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		// fields[0] is "name/suite", fields[1] is the new version.
		name := fields[0]
		if i := strings.Index(name, "/"); i >= 0 {
			name = name[:i]
		}
		if name == "" {
			continue
		}
		patches = append(patches, MissingPatch{
			Title:    name + " " + fields[1],
			Vendor:   "Debian/Ubuntu",
			Severity: "unknown",
			Category: "package-update",
			OSFamily: "linux",
		})
	}
	return patches
}

// parseAptGetSimulate parses `apt-get -s upgrade` output.
// Lines look like: "Inst openssl [3.0.2-0ubuntu1.17] (3.0.2-0ubuntu1.18 Ubuntu:22.04/noble-updates [amd64])"
func parseAptGetSimulate(out string) []MissingPatch {
	patches := []MissingPatch{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		version := ""
		if i := strings.Index(line, "("); i >= 0 {
			if j := strings.Index(line[i:], " "); j >= 0 {
				version = line[i+1 : i+j]
			}
		}
		title := fields[1]
		if version != "" {
			title += " " + version
		}
		patches = append(patches, MissingPatch{
			Title:    title,
			Vendor:   "Debian/Ubuntu",
			Severity: "unknown",
			Category: "package-update",
			OSFamily: "linux",
		})
	}
	return patches
}

// scanDnf parses `dnf check-update` output. dnf exits 100 when updates
// exist; that exit code is success for a scan.
func scanDnf(ctx context.Context) ([]MissingPatch, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "dnf", "check-update", "--quiet")
	out, err := cmd.Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 100 {
			// 100 = updates available; output is still valid.
		} else {
			return nil, "", &scanError{"dnf check-update failed: " + err.Error()}
		}
	}
	return parseDnfCheckUpdate(string(out)), "", nil
}

// parseDnfCheckUpdate parses `dnf check-update` lines:
// "openssl.x86_64  1:3.0.7-18.el9  updates". Header and status lines
// are skipped: a real entry's first field is always "name.arch".
func parseDnfCheckUpdate(out string) []MissingPatch {
	patches := []MissingPatch{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.Contains(fields[0], ".") {
			continue
		}
		name := fields[0]
		if i := strings.LastIndex(name, "."); i >= 0 {
			name = name[:i]
		}
		patches = append(patches, MissingPatch{
			Title:    name + " " + fields[1],
			Vendor:   "Red Hat/Fedora",
			Severity: "unknown",
			Category: "package-update",
			OSFamily: "linux",
		})
	}
	return patches
}
