package jobs

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"time"
)

// PowerAction queues an OS restart or shutdown. It is only called when
// the agent was started with --allow-power-actions (checked in
// Executor.Execute), so a stray job can never reboot a machine during
// testing. Commands are argument lists, never a shell. delay is in
// seconds (0 = now).
func PowerAction(ctx context.Context, action string, delay int) error {
	if action != "restart" && action != "shutdown" {
		return fmt.Errorf("unknown power action %q", action)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux", "darwin":
		if action == "restart" {
			cmd = exec.CommandContext(ctx, "shutdown", "-r", fmt.Sprintf("+%d", delay/60))
			if delay == 0 {
				cmd = exec.CommandContext(ctx, "shutdown", "-r", "now")
			}
		} else {
			cmd = exec.CommandContext(ctx, "shutdown", "-h", "now")
			if delay > 0 {
				cmd = exec.CommandContext(ctx, "shutdown", "-h", fmt.Sprintf("+%d", delay/60))
			}
		}
	case "windows":
		if action == "restart" {
			cmd = exec.CommandContext(ctx, "shutdown", "/r", "/t", fmt.Sprintf("%d", delay))
		} else {
			cmd = exec.CommandContext(ctx, "shutdown", "/s", "/t", fmt.Sprintf("%d", delay))
		}
	default:
		return fmt.Errorf("power actions not supported on %s", runtime.GOOS)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s failed: %v: %s", action, err, string(out))
	}
	return nil
}
