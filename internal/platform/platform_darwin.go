package platform

import (
	"context"
	"slices"
	"strconv"
	"strings"
)

func (h Host) Processes(ctx context.Context) ([]Process, bool) {
	output, err := run(ctx, "/bin/ps", false, "-A", "-o", "pid=,comm=")
	entries := []Process{}
	for line := range strings.SplitSeq(output, "\n") {
		pid, name, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		id, e := strconv.ParseInt(pid, 10, 32)
		if e == nil {
			entries = append(entries, Process{int32(id), normalizedProcess(strings.TrimSpace(name))})
		}
	}
	return entries, err == nil
}
func (h Host) PortOwners(ctx context.Context, port int) []int32 {
	output, _ := run(ctx, "/usr/sbin/lsof", false, "-Di", "-nP", "-a", "-iTCP:"+strconv.Itoa(port), "-sTCP:LISTEN", "-Fp")
	var owners []int32
	for line := range strings.SplitSeq(output, "\n") {
		if len(line) < 2 || line[0] != 'p' {
			continue
		}
		if id, err := strconv.ParseInt(line[1:], 10, 32); err == nil && id > 0 {
			owners = append(owners, int32(id))
		}
	}
	slices.Sort(owners)
	return slices.Compact(owners)
}
