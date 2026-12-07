package platform

import (
	"context"
	"slices"
	"strings"

	connections "github.com/shirou/gopsutil/v4/net"
)

// PortOwners returns visible TCP listeners. An empty result can reflect
// OS permissions, process races, or unavailable ownership information.
func (h Host) PortOwners(ctx context.Context, port int) []int32 {
	entries, err := connections.ConnectionsWithContext(ctx, "tcp")
	if err != nil {
		return nil
	}
	owners := []int32{}
	for _, entry := range entries {
		if entry.Laddr.Port == uint32(port) && strings.EqualFold(entry.Status, "LISTEN") && entry.Pid > 0 {
			owners = append(owners, entry.Pid)
		}
	}
	slices.Sort(owners)
	return slices.Compact(owners)
}
