//go:build linux || darwin

package checks

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
)

func dockerDial(ctx context.Context, _, _ string) (net.Conn, error) {
	var dialer net.Dialer
	c, err := dialer.DialContext(ctx, "unix", "/var/run/docker.sock")
	if err != nil && runtime.GOOS == "darwin" {
		if home, homeErr := os.UserHomeDir(); homeErr == nil {
			return dialer.DialContext(ctx, "unix", filepath.Join(home, ".docker", "run", "docker.sock"))
		}
	}
	return c, err
}
