package jobs

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/nullitsm/null-endpoint-agent/internal/collect"
)

// DiagnosticsOutput is the diagnostics job output
// (diagnostics_service.apply_diagnostics_result consumes it). It is
// the real local facts the agent already collects for inventory —
// nothing is invented, and no command is run: diagnostics only reads
// what collect.Collect already gathers.
type DiagnosticsOutput struct {
	CollectedAt   string             `json:"collected_at"`
	Hostname      string             `json:"hostname"`
	OS            collect.OSInfo     `json:"os"`
	Hardware      collect.Hardware   `json:"hardware"`
	Network       collect.Network    `json:"network"`
	Software      []collect.Software `json:"software"`
	Services      []collect.Service  `json:"services"`
	SoftwareCount int                `json:"software_count"`
	ServiceCount  int                `json:"service_count"`
}

// CollectDiagnostics gathers a fresh inventory snapshot and returns
// it as the diagnostics result. collectFn is injected (Executor's
// CollectInventory) so tests can run without touching the host.
func CollectDiagnostics(ctx context.Context, collectFn func() (*collect.Inventory, error)) (*DiagnosticsOutput, error) {
	if collectFn == nil {
		collectFn = collect.Collect
	}
	inv, err := collectFn()
	if err != nil {
		return nil, fmt.Errorf("diagnostics collection failed: %w", err)
	}
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown"
	}
	return &DiagnosticsOutput{
		CollectedAt:   inv.CollectedAt.Format(time.RFC3339),
		Hostname:      hostname,
		OS:            inv.OS,
		Hardware:      inv.Hardware,
		Network:       inv.Network,
		Software:      inv.Software,
		Services:      inv.Services,
		SoftwareCount: len(inv.Software),
		ServiceCount:  len(inv.Services),
	}, nil
}
