//go:build linux

package jobs

import (
	"testing"
)

func TestParseAptListUpgradable(t *testing.T) {
	out := `Listing... Done
openssl/noble-updates 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.17]
curl/noble-updates 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.4]
`
	patches := parseAptListUpgradable(out)
	if len(patches) != 2 {
		t.Fatalf("expected 2 patches, got %d: %+v", len(patches), patches)
	}
	if patches[0].Title != "openssl 3.0.2-0ubuntu1.18" {
		t.Fatalf("unexpected title: %q", patches[0].Title)
	}
	if patches[0].Severity == "" || patches[0].OSFamily != "linux" {
		t.Fatalf("patch must carry severity and os_family: %+v", patches[0])
	}
	if patches[1].Title != "curl 8.5.0-2ubuntu10.6" {
		t.Fatalf("unexpected title: %q", patches[1].Title)
	}
}

func TestParseAptListUpgradableEmpty(t *testing.T) {
	patches := parseAptListUpgradable("Listing... Done\n")
	if len(patches) != 0 {
		t.Fatalf("expected no patches, got %+v", patches)
	}
}

func TestParseAptGetSimulate(t *testing.T) {
	out := `Reading package lists... Done
Inst openssl [3.0.2-0ubuntu1.17] (3.0.2-0ubuntu1.18 Ubuntu:22.04/noble-updates [amd64])
Inst curl [8.5.0-2ubuntu10.4] (8.5.0-2ubuntu10.6 Ubuntu:22.04/noble-updates [amd64])
Conf openssl (3.0.2-0ubuntu1.18 Ubuntu:22.04/noble-updates [amd64])
`
	patches := parseAptGetSimulate(out)
	if len(patches) != 2 {
		t.Fatalf("expected 2 patches, got %d: %+v", len(patches), patches)
	}
	if patches[0].Title != "openssl 3.0.2-0ubuntu1.18" {
		t.Fatalf("unexpected title: %q", patches[0].Title)
	}
}

func TestParseDnfCheckUpdate(t *testing.T) {
	out := `Updating Subscription Management repositories.
Last metadata expiration check: 0:01:00 ago on Mon 08 Dec 2026.

openssl.x86_64  1:3.0.7-18.el9  updates
curl.x86_64     8.5.0-1.el9     updates
`
	patches := parseDnfCheckUpdate(out)
	if len(patches) != 2 {
		t.Fatalf("expected 2 patches, got %d: %+v", len(patches), patches)
	}
	if patches[0].Title != "openssl 1:3.0.7-18.el9" {
		t.Fatalf("unexpected title: %q", patches[0].Title)
	}
}
