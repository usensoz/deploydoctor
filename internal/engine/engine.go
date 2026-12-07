package engine

import (
	"context"
	"sync"
	"time"

	d "github.com/usensoz/deploydoctor/internal/diagnostics"
)

// Run preserves task order independently of completion order.
func Run(ctx context.Context, tasks []d.Check, workers int, timeout time.Duration) []d.Finding {
	if len(tasks) == 0 {
		return []d.Finding{}
	}
	results := make([][]d.Finding, len(tasks))
	jobs := make(chan int, len(tasks))
	for i := range tasks {
		jobs <- i
	}
	close(jobs)
	var group sync.WaitGroup
	for range min(max(workers, 1), len(tasks)) {
		group.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				probe, cancel := context.WithTimeout(ctx, timeout)
				results[i] = tasks[i].Run(probe)
				if probe.Err() != nil {
					results[i] = append(results[i], d.New("SYS000", d.Warn, "Probe did not complete", "The "+tasks[i].Category()+" probe reached its deadline or was canceled.", "The target or platform operation did not finish within the time budget.", "Retry with a suitable timeout or inspect the target locally."))
				}
				cancel()
			}
		})
	}
	group.Wait()
	combined := []d.Finding{}
	for _, result := range results {
		combined = append(combined, result...)
	}
	return combined
}
