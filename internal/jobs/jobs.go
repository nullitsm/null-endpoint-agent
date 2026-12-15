// Package jobs validates and executes agent jobs (API_CONTRACT.md §9.5).
//
// Hard rule: the agent executes ONLY the allowlisted job types, and only
// payloads that match the allowlisted shape for that type. Anything else
// is REJECTED (reported to the server with status "rejected") and never
// executed. The backend never sends arbitrary shell strings, and this
// agent never runs one: commands are executed as argument lists, never
// through a shell.
package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/nullitsm/null-endpoint-agent/internal/client"
	"github.com/nullitsm/null-endpoint-agent/internal/collect"
)

// AllowedTypes is the job-type allowlist (contract §9.5, mirrored from
// the backend's agent_service.JOB_TYPES).
var AllowedTypes = map[string]bool{
	"patch_scan":        true,
	"inventory_refresh": true,
	"config_apply":      true,
	"patch_deploy":      true,
	"app_deploy":        true,
	"app_uninstall":     true,
	"diagnostics":       true,
	"vuln_scan":         true,
	"misconfig_scan":    true,
	"restart":           true,
	"shutdown":          true,
}

// maxPayloadBytes caps job payloads; anything larger is rejected.
const maxPayloadBytes = 64 * 1024

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// shellMetachars are characters that must never appear in a job payload
// string value. Their presence means the payload is outside the
// allowlisted shape and the job is rejected. (Spaces are allowed:
// titles may contain them. Control characters are rejected separately
// in containsShellMetachars.)
const shellMetachars = "; & | $ ` \\ ' \" < > ( ) { } * ? ~ # !"

func containsShellMetachars(s string) bool {
	for _, r := range s {
		if strings.ContainsRune(shellMetachars, r) {
			return true
		}
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// allowedKeys maps each job type to the payload keys it may carry.
// config_apply settings are further validated against the allowlist
// in validateTypedFields (keys + value types/ranges).
var allowedKeys = map[string]map[string]bool{
	"patch_scan":        {},
	"inventory_refresh": {},
	"config_apply":      {"settings": true, "policy_id": true},
	"patch_deploy":      {"patch_id": true, "package": true, "package_name": true, "kb_id": true, "title": true},
	"app_deploy":        {"package": true, "package_name": true, "app_package_id": true, "title": true},
	"app_uninstall":     {"package": true, "package_name": true, "app_package_id": true, "title": true},
	"diagnostics":       {},
	"vuln_scan":         {"verify_finding_id": true},
	"misconfig_scan":    {"verify_finding_id": true},
	"restart":           {"delay_seconds": true},
	"shutdown":          {"delay_seconds": true},
}

// Validate checks a job against the allowlist and its payload shape.
// It returns nil only when the job may be executed. Validation never
// executes anything.
func Validate(job *client.Job) error {
	if job == nil {
		return fmt.Errorf("job is nil")
	}
	if !AllowedTypes[job.Type] {
		return fmt.Errorf("job type %q is not allowlisted", job.Type)
	}
	if !uuidRe.MatchString(job.JobID) {
		return fmt.Errorf("job_id %q is not a UUID", job.JobID)
	}
	if len(job.Payload) > maxPayloadBytes {
		return fmt.Errorf("job payload exceeds %d bytes", maxPayloadBytes)
	}
	raw := job.Payload
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("job payload is not a JSON object: %w", err)
	}
	if payload == nil {
		payload = map[string]json.RawMessage{}
	}
	keys, ok := allowedKeys[job.Type]
	if !ok {
		return fmt.Errorf("no payload shape defined for job type %q", job.Type)
	}
	for k, v := range payload {
		if !keys[k] {
			return fmt.Errorf("payload key %q is not allowed for job type %q", k, job.Type)
		}
		if err := checkValueStrings(v); err != nil {
			return fmt.Errorf("payload key %q: %w", k, err)
		}
	}
	if err := validateTypedFields(job.Type, payload); err != nil {
		return err
	}
	if job.ExpiresAt != "" {
		if exp, err := time.Parse(time.RFC3339, job.ExpiresAt); err == nil && time.Now().UTC().After(exp) {
			return fmt.Errorf("job expired at %s", job.ExpiresAt)
		}
	}
	return nil
}

// checkValueStrings walks a JSON value and rejects any string containing
// shell metacharacters or control characters.
func checkValueStrings(raw json.RawMessage) error {
	var v interface{}
	if err := json.Unmarshal(raw, &v); err != nil {
		return fmt.Errorf("invalid JSON value: %w", err)
	}
	return checkValue(v)
}

func checkValue(v interface{}) error {
	switch t := v.(type) {
	case string:
		if containsShellMetachars(t) {
			return fmt.Errorf("string value contains shell metacharacters or control characters")
		}
		return nil
	case map[string]interface{}:
		for k, val := range t {
			if containsShellMetachars(k) {
				return fmt.Errorf("object key contains shell metacharacters")
			}
			if err := checkValue(val); err != nil {
				return err
			}
		}
		return nil
	case []interface{}:
		for _, val := range t {
			if err := checkValue(val); err != nil {
				return err
			}
		}
		return nil
	default:
		return nil
	}
}

// validateTypedFields checks per-type value shapes (UUIDs, integers,
// package-name charset).
func validateTypedFields(jobType string, payload map[string]json.RawMessage) error {
	getString := func(key string) (string, bool) {
		raw, ok := payload[key]
		if !ok {
			return "", false
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", false
		}
		return s, true
	}
	switch jobType {
	case "patch_deploy":
		patchID, ok := getString("patch_id")
		if !ok || patchID == "" {
			return fmt.Errorf("patch_deploy requires patch_id")
		}
		if !uuidRe.MatchString(patchID) {
			return fmt.Errorf("patch_id %q is not a UUID", patchID)
		}
		for _, key := range []string{"package", "package_name"} {
			if pkg, ok := getString(key); ok {
				if !validPackageName(pkg) {
					return fmt.Errorf("%s %q is not a valid package name", key, pkg)
				}
			}
		}
		if kb, ok := getString("kb_id"); ok {
			if !regexp.MustCompile(`^KB[0-9]{6,8}$`).MatchString(strings.ToUpper(kb)) {
				return fmt.Errorf("kb_id %q is not a valid KB identifier", kb)
			}
		}
	case "vuln_scan", "misconfig_scan":
		if id, ok := getString("verify_finding_id"); ok {
			if !uuidRe.MatchString(id) {
				return fmt.Errorf("verify_finding_id %q is not a UUID", id)
			}
		}
	case "restart", "shutdown":
		if raw, ok := payload["delay_seconds"]; ok {
			var n float64
			if err := json.Unmarshal(raw, &n); err != nil {
				return fmt.Errorf("delay_seconds must be a number")
			}
			if n < 0 || n > 3600 || n != float64(int(n)) {
				return fmt.Errorf("delay_seconds must be an integer between 0 and 3600")
			}
		}
	case "config_apply":
		if raw, ok := payload["settings"]; ok {
			var m map[string]interface{}
			if err := json.Unmarshal(raw, &m); err != nil {
				return fmt.Errorf("settings must be a JSON object")
			}
			if len(m) == 0 {
				return fmt.Errorf("settings must not be empty")
			}
			if err := validateConfigSettings(m); err != nil {
				return err
			}
		} else {
			return fmt.Errorf("config_apply requires settings")
		}
		if id, ok := getString("policy_id"); ok {
			if !uuidRe.MatchString(id) {
				return fmt.Errorf("policy_id %q is not a UUID", id)
			}
		}
	case "app_deploy", "app_uninstall":
		pkg, _ := getString("package")
		if alt, ok := getString("package_name"); ok && pkg == "" {
			pkg = alt
		}
		if pkg == "" {
			return fmt.Errorf("%s requires a package name", jobType)
		}
		if !validPackageName(pkg) {
			return fmt.Errorf("package %q is not a valid package name", pkg)
		}
		if id, ok := getString("app_package_id"); ok {
			if !uuidRe.MatchString(id) {
				return fmt.Errorf("app_package_id %q is not a UUID", id)
			}
		}
	}
	return nil
}

var packageNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+:~_-]*$`)

// validPackageName reports whether s is a safe package identifier: no
// whitespace, slashes, or shell metacharacters, and no leading dash
// (which would be parsed as an option by the package manager).
func validPackageName(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	return packageNameRe.MatchString(s)
}

// payloadMap decodes the job payload into a string map for executors.
// Validate must have passed first.
func payloadMap(job *client.Job) map[string]interface{} {
	var m map[string]interface{}
	if len(job.Payload) == 0 {
		return map[string]interface{}{}
	}
	if err := json.Unmarshal(job.Payload, &m); err != nil {
		return map[string]interface{}{}
	}
	if m == nil {
		m = map[string]interface{}{}
	}
	return m
}

func payloadString(payload map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := payload[k]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

// Executor runs validated jobs. CollectInventory / SubmitInventory are
// injected so inventory_refresh can be tested without a server.
type Executor struct {
	// AllowPower gates restart/shutdown: without it those jobs are
	// rejected, so a stray job can never reboot a machine during
	// testing.
	AllowPower bool
	// Hostname is reported in vuln_scan results.
	Hostname string
	// CollectInventory gathers a fresh inventory snapshot.
	CollectInventory func() (*collect.Inventory, error)
	// SubmitInventory sends a snapshot to the server (nil = skip send,
	// still report the job as succeeded when collection worked).
	SubmitInventory func(inv *collect.Inventory) error
	// ConfigApplier applies config_apply settings (nil = default
	// applier using the real OS locations).
	ConfigApplier *ConfigApplier
}

// Result is the outcome of executing one job.
type Result struct {
	// Status is "succeeded", "failed", or "rejected".
	Status string
	// Output is the JSON output reported to the server (nil when none).
	Output interface{}
	// Error is a human-readable error string (empty on success).
	Error string
}

// Execute validates then runs the job. A validation failure returns a
// "rejected" result and nothing is executed. Execution failures return
// "failed" with the error; they are honest failures, not rejections.
func (e *Executor) Execute(ctx context.Context, job *client.Job) Result {
	started := time.Now().UTC()
	_ = started
	if err := Validate(job); err != nil {
		return Result{Status: "rejected", Error: "job rejected: " + err.Error()}
	}
	payload := payloadMap(job)
	switch job.Type {
	case "patch_scan":
		out, err := ScanPatches(ctx)
		if err != nil {
			return Result{Status: "failed", Error: err.Error()}
		}
		return Result{Status: "succeeded", Output: out}
	case "patch_deploy":
		out, err := DeployPatch(ctx, payload)
		if err != nil {
			// DeployPatch reports per-patch failure inside its output
			// (the server handler needs patch_id + status); the job
			// itself is "failed" only when no output could be built.
			if out != nil {
				return Result{Status: "failed", Output: out, Error: err.Error()}
			}
			return Result{Status: "failed", Error: err.Error()}
		}
		return Result{Status: "succeeded", Output: out}
	case "app_deploy":
		out, err := DeployApp(ctx, payload)
		if err != nil {
			if out != nil {
				return Result{Status: "failed", Output: out, Error: err.Error()}
			}
			return Result{Status: "failed", Error: err.Error()}
		}
		return Result{Status: "succeeded", Output: out}
	case "app_uninstall":
		out, err := UninstallApp(ctx, payload)
		if err != nil {
			if out != nil {
				return Result{Status: "failed", Output: out, Error: err.Error()}
			}
			return Result{Status: "failed", Error: err.Error()}
		}
		return Result{Status: "succeeded", Output: out}
	case "diagnostics":
		collectFn := e.CollectInventory
		if collectFn == nil {
			collectFn = collect.Collect
		}
		out, err := CollectDiagnostics(ctx, collectFn)
		if err != nil {
			return Result{Status: "failed", Error: err.Error()}
		}
		return Result{Status: "succeeded", Output: out}
	case "vuln_scan":
		out, err := RunVulnScan(ctx, e.Hostname)
		if err != nil {
			return Result{Status: "failed", Error: err.Error()}
		}
		return Result{Status: "succeeded", Output: out}
	case "misconfig_scan":
		out, err := RunMisconfigScan(ctx, e.Hostname)
		if err != nil {
			return Result{Status: "failed", Error: err.Error()}
		}
		return Result{Status: "succeeded", Output: out}
	case "inventory_refresh":
		collectFn := e.CollectInventory
		if collectFn == nil {
			collectFn = collect.Collect
		}
		inv, err := collectFn()
		if err != nil {
			return Result{Status: "failed", Error: "inventory collection failed: " + err.Error()}
		}
		if e.SubmitInventory != nil {
			if err := e.SubmitInventory(inv); err != nil {
				return Result{Status: "failed", Error: "inventory submission failed: " + err.Error()}
			}
		}
		return Result{Status: "succeeded", Output: map[string]interface{}{
			"collected_at":   inv.CollectedAt.Format(time.RFC3339),
			"software_count": len(inv.Software),
			"service_count":  len(inv.Services),
		}}
	case "restart", "shutdown":
		if !e.AllowPower {
			return Result{Status: "rejected", Error: "job rejected: power actions require the --allow-power-actions flag"}
		}
		delay := 0
		if v, ok := payload["delay_seconds"]; ok {
			if f, ok := v.(float64); ok {
				delay = int(f)
			}
		}
		if err := PowerAction(ctx, job.Type, delay); err != nil {
			return Result{Status: "failed", Error: err.Error()}
		}
		return Result{Status: "succeeded", Output: map[string]interface{}{
			"action": job.Type,
			"detail": fmt.Sprintf("%s queued", job.Type),
		}}
	case "config_apply":
		applier := e.ConfigApplier
		if applier == nil {
			applier = DefaultConfigApplier()
		}
		settings, ok := payload["settings"].(map[string]interface{})
		if !ok {
			return Result{Status: "failed", Error: "config_apply requires a settings object"}
		}
		out, err := applier.Apply(ctx, settings)
		if err != nil {
			// The per-setting results are the honest record: the job
			// is "failed" when any setting failed, with the output
			// attached so the server can record what was verified.
			if out != nil {
				return Result{Status: "failed", Output: out, Error: err.Error()}
			}
			return Result{Status: "failed", Error: err.Error()}
		}
		return Result{Status: "succeeded", Output: out}
	default:
		return Result{Status: "rejected", Error: fmt.Sprintf("job type %q is not allowlisted", job.Type)}
	}
}
