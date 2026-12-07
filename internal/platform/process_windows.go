package platform

import (
	"context"
	ps "github.com/shirou/gopsutil/v4/process"
)

func (h Host) Processes(ctx context.Context) ([]Process, bool) {
	pids, err := ps.PidsWithContext(ctx)
	if err != nil {
		return nil, false
	}
	entries := make([]Process, 0, min(len(pids), 4096))
	complete := len(pids) <= 4096
	for _, pid := range pids[:min(len(pids), 4096)] {
		if ctx.Err() != nil {
			return entries, false
		}
		p, err := ps.NewProcessWithContext(ctx, pid)
		if err != nil {
			continue
		}
		name, err := p.NameWithContext(ctx)
		if err != nil {
			complete = false
			continue
		}
		entries = append(entries, Process{pid, normalizedProcess(name)})
	}
	return entries, complete
}
