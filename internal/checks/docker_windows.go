package checks

import (
	"context"
	"net"

	"github.com/Microsoft/go-winio"
)

func dockerDial(ctx context.Context, _, _ string) (net.Conn, error) {
	return winio.DialPipeContext(ctx, `\\.\pipe\docker_engine`)
}
