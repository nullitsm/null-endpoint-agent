package jobs

import (
	"context"
	"strings"
	"testing"

	"github.com/nullitsm/null-endpoint-agent/internal/collect"
)

func TestValidateAppDeployShapes(t *testing.T) {
	if err := Validate(job("app_deploy", `{"package": "curl", "app_package_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}`)); err != nil {
		t.Fatalf("valid app_deploy must validate: %v", err)
	}
	if err := Validate(job("app_deploy", `{"package_name": "curl"}`)); err != nil {
		t.Fatalf("app_deploy with package_name must validate: %v", err)
	}
	if err := Validate(job("app_deploy", `{}`)); err == nil {
		t.Fatal("app_deploy without a package name must be rejected")
	}
	if err := Validate(job("app_deploy", `{"package": "curl; rm -rf /"}`)); err == nil {
		t.Fatal("app_deploy with shell metacharacters must be rejected")
	}
	if err := Validate(job("app_deploy", `{"package": "--help"}`)); err == nil {
		t.Fatal("app_deploy with a leading-dash package must be rejected")
	}
	if err := Validate(job("app_deploy", `{"package": "curl", "app_package_id": "not-a-uuid"}`)); err == nil {
		t.Fatal("app_deploy with a non-UUID app_package_id must be rejected")
	}
	if err := Validate(job("app_deploy", `{"package": "curl", "command": "id"}`)); err == nil {
		t.Fatal("app_deploy with an extra payload key must be rejected")
	}
}

func TestDeployAppWithoutPackageFailsHonestly(t *testing.T) {
	out, err := DeployApp(context.Background(), map[string]interface{}{
		"app_package_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
	})
	if err == nil {
		t.Fatal("expected DeployApp to fail without a package name")
	}
	if out == nil || out.Status != "failed" {
		t.Fatalf("expected failed output, got %+v", out)
	}
	if !strings.Contains(out.Detail, "cannot be resolved to an installable package") {
		t.Fatalf("expected honest detail, got %q", out.Detail)
	}
}

func TestValidateDiagnosticsShape(t *testing.T) {
	if err := Validate(job("diagnostics", `{}`)); err != nil {
		t.Fatalf("diagnostics with an empty payload must validate: %v", err)
	}
	if err := Validate(job("diagnostics", `{"target": "10.0.0.1"}`)); err == nil {
		t.Fatal("diagnostics with a payload key must be rejected")
	}
	if err := Validate(job("diagnostics", `{"command": "id"}`)); err == nil {
		t.Fatal("diagnostics with a command key must be rejected")
	}
}

func TestCollectDiagnostics(t *testing.T) {
	out, err := CollectDiagnostics(context.Background(), collect.Collect)
	if err != nil {
		t.Fatalf("CollectDiagnostics failed: %v", err)
	}
	if out.Hostname == "" {
		t.Fatal("diagnostics must report a hostname")
	}
	if out.OS.Name == "" {
		t.Fatal("diagnostics must report an OS name")
	}
	if out.SoftwareCount != len(out.Software) {
		t.Fatalf("software_count %d does not match software list length %d", out.SoftwareCount, len(out.Software))
	}
	if out.ServiceCount != len(out.Services) {
		t.Fatalf("service_count %d does not match services list length %d", out.ServiceCount, len(out.Services))
	}
	if out.CollectedAt == "" {
		t.Fatal("diagnostics must report collected_at")
	}
}

func TestExecutorDiagnosticsUsesInjectedCollector(t *testing.T) {
	called := false
	e := &Executor{
		CollectInventory: func() (*collect.Inventory, error) {
			called = true
			inv, err := collect.Collect()
			return inv, err
		},
	}
	res := e.Execute(context.Background(), job("diagnostics", `{}`))
	if res.Status != "succeeded" {
		t.Fatalf("expected diagnostics to succeed, got %+v", res)
	}
	if !called {
		t.Fatal("expected the injected collector to be used")
	}
}

func TestValidateAppUninstallShapes(t *testing.T) {
	if err := Validate(job("app_uninstall", `{"package": "curl", "app_package_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}`)); err != nil {
		t.Fatalf("valid app_uninstall must validate: %v", err)
	}
	if err := Validate(job("app_uninstall", `{}`)); err == nil {
		t.Fatal("app_uninstall without a package name must be rejected")
	}
	if err := Validate(job("app_uninstall", `{"package": "curl; rm -rf /"}`)); err == nil {
		t.Fatal("app_uninstall with shell metacharacters must be rejected")
	}
	if err := Validate(job("app_uninstall", `{"package": "--purge"}`)); err == nil {
		t.Fatal("app_uninstall with a leading-dash package must be rejected")
	}
	if err := Validate(job("app_uninstall", `{"package": "curl", "purge": true}`)); err == nil {
		t.Fatal("app_uninstall with an extra payload key must be rejected")
	}
}

func TestUninstallAppWithoutPackageFailsHonestly(t *testing.T) {
	out, err := UninstallApp(context.Background(), map[string]interface{}{
		"app_package_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
	})
	if err == nil {
		t.Fatal("expected UninstallApp to fail without a package name")
	}
	if out == nil || out.Status != "failed" {
		t.Fatalf("expected failed output, got %+v", out)
	}
	if !strings.Contains(out.Detail, "no package was removed") {
		t.Fatalf("expected honest detail, got %q", out.Detail)
	}
}
