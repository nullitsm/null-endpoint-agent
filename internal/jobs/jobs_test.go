package jobs

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nullitsm/null-endpoint-agent/internal/client"
	"github.com/nullitsm/null-endpoint-agent/internal/collect"
)

func job(jobType, payload string) *client.Job {
	expires := time.Now().Add(time.Hour).Format(time.RFC3339)
	return &client.Job{
		JobID:     "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		Type:      jobType,
		Payload:   json.RawMessage(payload),
		IssuedAt:  time.Now().Format(time.RFC3339),
		ExpiresAt: expires,
	}
}

func TestValidateAllowlistedTypes(t *testing.T) {
	for _, typ := range []string{"patch_scan", "inventory_refresh", "config_apply", "patch_deploy", "app_deploy", "diagnostics", "vuln_scan", "misconfig_scan", "restart", "shutdown"} {
		payload := "{}"
		if typ == "patch_deploy" {
			payload = `{"patch_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}`
		}
		if typ == "app_deploy" {
			payload = `{"package":"curl"}`
		}
		if typ == "config_apply" {
			payload = `{"settings":{"ip_forwarding":false}}`
		}
		if err := Validate(job(typ, payload)); err != nil {
			t.Errorf("type %q should validate: %v", typ, err)
		}
	}
}

func TestValidateRejectsUnknownType(t *testing.T) {
	if err := Validate(job("run_shell", `{"command":"id"}`)); err == nil {
		t.Fatal("run_shell must be rejected")
	}
	if err := Validate(job("exec", `{}`)); err == nil {
		t.Fatal("exec must be rejected")
	}
	if err := Validate(job("", `{}`)); err == nil {
		t.Fatal("empty type must be rejected")
	}
}

func TestValidateRejectsShellMetacharacters(t *testing.T) {
	cases := []string{
		`{"patch_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","package":"openssl; rm -rf /"}`,
		`{"patch_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","package":"openssl $(id)"}`,
		`{"patch_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","package":"openssl | cat /etc/passwd"}`,
		`{"patch_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","package":"openssl` + "`id`" + `"}`,
		`{"patch_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","package":"openssl\nid"}`,
		`{"patch_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","package":"openssl' --help"}`,
		`{"patch_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","package":"openssl\" --help"}`,
		`{"patch_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","package":"openssl* "}`,
	}
	for _, payload := range cases {
		if err := Validate(job("patch_deploy", payload)); err == nil {
			t.Errorf("payload with shell metacharacters must be rejected: %s", payload)
		}
	}
}

func TestValidateRejectsUnknownPayloadKeys(t *testing.T) {
	if err := Validate(job("patch_scan", `{"command":"apt update"}`)); err == nil {
		t.Fatal("patch_scan with a command key must be rejected")
	}
	if err := Validate(job("vuln_scan", `{"target":"10.0.0.1"}`)); err == nil {
		t.Fatal("vuln_scan with a target key must be rejected")
	}
	if err := Validate(job("restart", `{"command":"reboot"}`)); err == nil {
		t.Fatal("restart with a command key must be rejected")
	}
}

func TestValidatePatchDeployShapes(t *testing.T) {
	if err := Validate(job("patch_deploy", `{}`)); err == nil {
		t.Fatal("patch_deploy without patch_id must be rejected")
	}
	if err := Validate(job("patch_deploy", `{"patch_id":"not-a-uuid"}`)); err == nil {
		t.Fatal("patch_deploy with a non-UUID patch_id must be rejected")
	}
	if err := Validate(job("patch_deploy", `{"patch_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","package":"--help"}`)); err == nil {
		t.Fatal("package starting with a dash (option injection) must be rejected")
	}
	if err := Validate(job("patch_deploy", `{"patch_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","package":"openssl"}`)); err != nil {
		t.Fatalf("valid patch_deploy must validate: %v", err)
	}
	if err := Validate(job("patch_deploy", `{"patch_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","package":"openssl","kb_id":"KB5034441"}`)); err != nil {
		t.Fatalf("valid patch_deploy with kb_id must validate: %v", err)
	}
	if err := Validate(job("patch_deploy", `{"patch_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","kb_id":"not-a-kb"}`)); err == nil {
		t.Fatal("invalid kb_id must be rejected")
	}
}

func TestValidateRejectsExpiredJob(t *testing.T) {
	j := job("patch_scan", `{}`)
	j.ExpiresAt = time.Now().Add(-time.Minute).Format(time.RFC3339)
	if err := Validate(j); err == nil {
		t.Fatal("expired job must be rejected")
	}
}

func TestValidateRejectsBadJobID(t *testing.T) {
	j := job("patch_scan", `{}`)
	j.JobID = "not-a-uuid"
	if err := Validate(j); err == nil {
		t.Fatal("non-UUID job_id must be rejected")
	}
}

func TestValidateDelaySecondsBounds(t *testing.T) {
	if err := Validate(job("restart", `{"delay_seconds": 3601}`)); err == nil {
		t.Fatal("delay_seconds above 3600 must be rejected")
	}
	if err := Validate(job("restart", `{"delay_seconds": -1}`)); err == nil {
		t.Fatal("negative delay_seconds must be rejected")
	}
	if err := Validate(job("restart", `{"delay_seconds": 60}`)); err != nil {
		t.Fatalf("delay_seconds 60 must validate: %v", err)
	}
}

func TestExecuteRejectsUnknownTypeWithoutRunning(t *testing.T) {
	ex := &Executor{Hostname: "test-host"}
	res := ex.Execute(context.Background(), job("run_shell", `{"command":"id"}`))
	if res.Status != "rejected" {
		t.Fatalf("expected rejected, got %s", res.Status)
	}
	if res.Output != nil {
		t.Fatalf("rejected job must have no output, got %v", res.Output)
	}
}

func TestExecuteConfigApplyRejectsUnallowlistedSetting(t *testing.T) {
	ex := &Executor{Hostname: "test-host"}
	res := ex.Execute(context.Background(), job("config_apply", `{"settings":{"foo":"bar"}}`))
	if res.Status != "rejected" {
		t.Fatalf("expected rejected, got %s", res.Status)
	}
	if !strings.Contains(res.Error, "not allowlisted") {
		t.Fatalf("expected 'not allowlisted' error, got %q", res.Error)
	}
}

func TestExecuteConfigApplyFailsHonestlyWhenUnsupported(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("firewall is unsupported on linux only")
	}
	ex := &Executor{Hostname: "test-host"}
	res := ex.Execute(context.Background(), job("config_apply", `{"settings":{"firewall_enabled":true}}`))
	if res.Status != "failed" {
		t.Fatalf("expected failed, got %s", res.Status)
	}
	if res.Output == nil {
		t.Fatal("expected the per-setting results to be attached to the failure")
	}
	if !strings.Contains(res.Error, "firewall_enabled") {
		t.Fatalf("expected the error to name the setting, got %q", res.Error)
	}
}

func TestExecutePowerActionsRequireFlag(t *testing.T) {
	ex := &Executor{Hostname: "test-host", AllowPower: false}
	for _, typ := range []string{"restart", "shutdown"} {
		res := ex.Execute(context.Background(), job(typ, `{}`))
		if res.Status != "rejected" {
			t.Fatalf("%s without --allow-power-actions: expected rejected, got %s", typ, res.Status)
		}
		if !strings.Contains(res.Error, "--allow-power-actions") {
			t.Fatalf("%s rejection must name the flag, got %q", typ, res.Error)
		}
	}
}

func TestExecuteInventoryRefreshUsesInjectedCollector(t *testing.T) {
	called := false
	ex := &Executor{
		Hostname: "test-host",
		CollectInventory: func() (*collect.Inventory, error) {
			called = true
			return &collect.Inventory{Software: []collect.Software{{Name: "x"}}}, nil
		},
		SubmitInventory: func(inv *collect.Inventory) error { return nil },
	}
	res := ex.Execute(context.Background(), job("inventory_refresh", `{}`))
	if !called {
		t.Fatal("injected collector was not called")
	}
	if res.Status != "succeeded" {
		t.Fatalf("expected succeeded, got %s (%s)", res.Status, res.Error)
	}
}

func TestExecutePatchDeployOnlyUUIDReportsFailedWithDetail(t *testing.T) {
	// Contract gap: the backend sends only patch_id, which cannot be
	// resolved to a package. The agent must fail honestly, not guess.
	ex := &Executor{Hostname: "test-host"}
	res := ex.Execute(context.Background(), job("patch_deploy", `{"patch_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}`))
	if res.Status != "failed" {
		t.Fatalf("expected failed, got %s", res.Status)
	}
	out, ok := res.Output.(*PatchDeployOutput)
	if !ok {
		t.Fatalf("expected *PatchDeployOutput, got %T", res.Output)
	}
	if out.Status != "failed" || out.PatchID != "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" {
		t.Fatalf("unexpected deploy output: %+v", out)
	}
	if !strings.Contains(out.Detail, "cannot be resolved") {
		t.Fatalf("detail must explain the unresolvable patch_id, got %q", out.Detail)
	}
}

func TestPatchScanOutputShape(t *testing.T) {
	// The output must match what apply_patch_scan_result consumes:
	// missing_patches (list) + scanned_at (iso string).
	out := &PatchScanOutput{
		MissingPatches: []MissingPatch{{Title: "openssl 3.0.2", Severity: "unknown", OSFamily: "linux"}},
		ScannedAt:      "2026-12-08T00:00:00Z",
	}
	if out.MissingPatches == nil || out.ScannedAt == "" {
		t.Fatal("output shape incomplete")
	}
	if out.MissingPatches[0].Title == "" || out.MissingPatches[0].Severity == "" {
		t.Fatal("each missing patch needs a title and a severity")
	}
}

func TestExecuteVulnScanReturnsResultsList(t *testing.T) {
	ex := &Executor{Hostname: "test-host"}
	res := ex.Execute(context.Background(), job("vuln_scan", `{}`))
	if res.Status != "succeeded" {
		t.Fatalf("expected succeeded, got %s (%s)", res.Status, res.Error)
	}
	out, ok := res.Output.(*VulnScanOutput)
	if !ok {
		t.Fatalf("expected *VulnScanOutput, got %T", res.Output)
	}
	if out.Results == nil {
		t.Fatal("results must be a list (possibly empty), not nil")
	}
	// Every result must carry a host and a severity; none may carry a
	// CVE the agent did not actually observe (v0.1.0 reports none).
	for _, r := range out.Results {
		if r.Host != "test-host" {
			t.Fatalf("result host must be the local hostname, got %q", r.Host)
		}
		if r.Severity == "" {
			t.Fatalf("result must have a severity: %+v", r)
		}
		if r.CVEID != "" {
			t.Fatalf("v0.1.0 must not report CVE findings it cannot verify: %+v", r)
		}
	}
}
