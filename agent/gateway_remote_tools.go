package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// foldSSHStderr folds a remote command's stderr into its exit error so callers
// can tell a tool's own diagnosis (e.g. uci "Entry not found") from a
// transport failure.
func foldSSHStderr(err error) error {
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(ee.Stderr)))
	}
	return err
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// runGatewayDockerOut runs `docker <args>` on the gateway and returns combined
// output; non-zero exit is an error.
func runGatewayDockerOut(ctx context.Context, args ...string) (string, error) {
	site := activeSite()
	if site == nil || !site.RemoteGatewayEnabled() {
		return "", fmt.Errorf("remote gateway not configured")
	}
	parts := append([]string{"docker"}, args...)
	quoted := make([]string, len(parts))
	for i, p := range parts {
		quoted[i] = shellQuote(p)
	}
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	out, err := runGatewayScript(cctx, site, strings.Join(quoted, " ")+"\n", 25*time.Second)
	return string(out), err
}
