package collect

import (
	"bytes"
	"context"
	"os/exec"
	"time"
)

// runCmdWithStdin runs name with args directly (never through a shell)
// and returns stdout. Commands are bounded to 30s so a hung OS tool
// cannot hang the agent.
func runCmdWithStdin(name string, stdin []byte, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return out.String(), nil
}
