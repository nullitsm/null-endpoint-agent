// Command null-agent is the NULL ITSM endpoint agent.
//
// It enrolls a device with a one-time enrollment token, then reports
// heartbeats and real inventory to the NULL backend and executes
// allowlisted jobs. See README.md for usage.
//
// The device token is stored in a 0600 credentials file and is never
// printed or logged.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/nullitsm/null-endpoint-agent/internal/agent"
	"github.com/nullitsm/null-endpoint-agent/internal/client"
	"github.com/nullitsm/null-endpoint-agent/internal/collect"
	"github.com/nullitsm/null-endpoint-agent/internal/config"
)

const usage = `null-agent: NULL ITSM endpoint agent (version %s)

Usage:
  null-agent enroll --server <url> --token <enrollment-token>
  null-agent run [--server <url>] [--once] [--allow-power-actions] [--allow-self-update]
                 [--edr-test-folder <dir>] [--no-edr]
  null-agent version

Global flags:
  --config-dir <dir>   Config/credential directory (default: OS user config dir/null-agent,
                       or $NULL_AGENT_CONFIG_DIR)
  --server <url>       NULL backend base URL (enroll requires it; run defaults to the
                       URL stored at enrollment)

Enrollment token can also come from $NULL_AGENT_ENROLLMENT_TOKEN.
The device token returned at enrollment is stored in credentials.json
(0600) and is never printed or logged.

EDR Phase 1 observe-only telemetry runs with the agent: process and
network snapshot diffs every 15 seconds, scoped file metadata for
Downloads plus the optional --edr-test-folder, batch upload every 60
seconds. No command lines, usernames, file contents, or payloads are
collected, and nothing is killed, quarantined, or isolated. Disable
with --no-edr (or $NULL_AGENT_EDR=off). Test folder can also come
from $NULL_AGENT_EDR_TEST_FOLDER.

Job allowlist: patch_scan, inventory_refresh, config_apply, patch_deploy,
app_deploy, app_uninstall, diagnostics, vuln_scan, misconfig_scan, restart, shutdown. Anything else is rejected, never executed.
restart/shutdown additionally require --allow-power-actions.
`

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, config.Version)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "--version", "-version":
		fmt.Printf("null-agent %s\n", config.Version)
	case "enroll":
		os.Exit(cmdEnroll(os.Args[2:]))
	case "run":
		os.Exit(cmdRun(os.Args[2:]))
	case "help", "--help", "-h":
		fmt.Printf(usage, config.Version)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		fmt.Fprintf(os.Stderr, usage, config.Version)
		os.Exit(2)
	}
}

func cmdEnroll(args []string) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	server := fs.String("server", "", "NULL backend base URL")
	token := fs.String("token", "", "one-time enrollment token (or $NULL_AGENT_ENROLLMENT_TOKEN)")
	tokenLong := fs.String("enrollment-token", "", "one-time enrollment token")
	configDir := fs.String("config-dir", config.DefaultDir(), "config/credential directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	tok := firstNonEmpty(*token, *tokenLong, os.Getenv("NULL_AGENT_ENROLLMENT_TOKEN"))
	if *server == "" {
		*server = os.Getenv("NULL_AGENT_SERVER")
	}
	if *server == "" {
		fmt.Fprintln(os.Stderr, "enroll: --server is required (or $NULL_AGENT_SERVER)")
		return 2
	}
	if tok == "" {
		fmt.Fprintln(os.Stderr, "enroll: --token is required (or $NULL_AGENT_ENROLLMENT_TOKEN)")
		return 2
	}
	cli, err := client.New(*server)
	if err != nil {
		fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
		return 1
	}
	hostname, osName, osVersion, arch, serial := collect.DeviceIdentity()
	resp, err := cli.Enroll(context.Background(), client.EnrollRequest{
		EnrollmentToken: tok,
		Device: client.DeviceInfo{
			Hostname:  hostname,
			OS:        osName,
			OSVersion: osVersion,
			Arch:      arch,
			Serial:    serial,
		},
	})
	if err != nil {
		if errors.Is(err, client.ErrUnauthorized) {
			fmt.Fprintln(os.Stderr, "enroll: enrollment token is invalid, expired, or already used")
			return 1
		}
		fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
		return 1
	}
	cfg := &config.Config{
		ServerURL:      strings.TrimRight(*server, "/"),
		DeviceID:       resp.DeviceID,
		OrganizationID: resp.EnrolledOrganizationID,
	}
	// The device token is stored, never printed.
	if err := config.Save(*configDir, cfg, &config.Credentials{DeviceToken: resp.DeviceToken}); err != nil {
		fmt.Fprintf(os.Stderr, "enroll: failed to store credentials: %v\n", err)
		return 1
	}
	fmt.Printf("enrolled device %s into organization %s\n", resp.DeviceID, resp.EnrolledOrganizationID)
	fmt.Printf("credentials stored in %s (0600)\n", *configDir)
	// Best-effort first inventory: enrollment already succeeded, so a
	// failed inventory is a warning, not an enrollment failure.
	if err := submitFirstInventory(cli, cfg, resp.DeviceToken); err != nil {
		fmt.Fprintf(os.Stderr, "warning: first inventory submission failed: %v (the agent will retry on start)\n", err)
	}
	return 0
}

func submitFirstInventory(cli *client.Client, cfg *config.Config, token string) error {
	inv, err := collect.Collect()
	if err != nil {
		return err
	}
	data, err := jsonMarshalMap(inv)
	if err != nil {
		return err
	}
	return cli.SubmitInventory(context.Background(), cfg.DeviceID, token, data)
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	server := fs.String("server", "", "NULL backend base URL (default: stored at enrollment)")
	once := fs.Bool("once", false, "run a single heartbeat/inventory/job cycle, then exit")
	allowPower := fs.Bool("allow-power-actions", false, "allow restart/shutdown jobs (off by default)")
	allowSelfUpdate := fs.Bool("allow-self-update", false, "install verified updates offered by the server")
	configDir := fs.String("config-dir", config.DefaultDir(), "config/credential directory")
	edrTestFolder := fs.String("edr-test-folder", "", "validation watched folder for EDR file telemetry (beside Downloads)")
	noEDR := fs.Bool("no-edr", false, "disable observe-only EDR telemetry")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*configDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "run: %v\n", err)
		return 1
	}
	serverURL := firstNonEmpty(*server, os.Getenv("NULL_AGENT_SERVER"), cfg.ServerURL)
	cli, err := client.New(serverURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "run: %v\n", err)
		return 1
	}
	runner, err := agent.New(cli, *configDir, *allowPower, *allowSelfUpdate)
	if err != nil {
		fmt.Fprintf(os.Stderr, "run: %v\n", err)
		return 1
	}
	runner.EDRTestFolder = firstNonEmpty(*edrTestFolder, os.Getenv("NULL_AGENT_EDR_TEST_FOLDER"))
	if *noEDR || os.Getenv("NULL_AGENT_EDR") == "off" {
		runner.EDREnabled = false
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("null-agent %s starting (device %s, server %s)", config.Version, runner.DeviceID(), serverURL)
	var runErr error
	if *once {
		runErr = runner.RunOnce(ctx)
	} else {
		runErr = runner.Run(ctx)
	}
	if runErr == nil {
		return 0
	}
	if errors.Is(runErr, agent.ErrUnenrolled) {
		fmt.Fprintln(os.Stderr, "unenrolled: this device's credential was rejected by the server. Re-enroll with a fresh enrollment token.")
		return 3
	}
	if errors.Is(runErr, agent.ErrUpdated) {
		fmt.Fprintln(os.Stderr, "agent updated; restart to run the new version.")
		return 0
	}
	fmt.Fprintf(os.Stderr, "run: %v\n", runErr)
	return 1
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// jsonMarshalMap converts a struct to the map form the inventory
// endpoint accepts (exactly the six top-level sections).
func jsonMarshalMap(v interface{}) (map[string]interface{}, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]interface{}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return m, nil
}
