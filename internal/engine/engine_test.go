package engine

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	d "github.com/usensoz/deploydoctor/internal/diagnostics"
)

func TestRunBoundedAndOrdered(t *testing.T) {
	var active, peak atomic.Int32
	tasks := []d.Check{}
	started := make(chan struct{}, 8)
	done := make(chan []d.Finding, 1)
	unblock := make(chan struct{})
	for index := range 8 {
		tasks = append(tasks, d.Task{Name: "fixture", Probe: func(ctx context.Context) []d.Finding {
			now := active.Add(1)
			defer active.Add(-1)
			for highest := peak.Load(); now > highest && !peak.CompareAndSwap(highest, now); highest = peak.Load() {
			}
			started <- struct{}{}
			select {
			case <-unblock:
			case <-ctx.Done():
			}
			return []d.Finding{{Code: fmt.Sprint(index)}}
		}})
	}
	go func() { done <- Run(context.Background(), tasks, 2, 2*time.Second) }()
	for range 2 {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("workers did not start")
		}
	}
	close(unblock)
	result := <-done
	if len(result) != 8 || peak.Load() != 2 {
		t.Fatalf("findings=%d, peak=%d", len(result), peak.Load())
	}
	for n, result := range result {
		if result.Code != fmt.Sprint(n) {
			t.Fatalf("out of order: %v", result)
		}
	}
}
func TestTimeoutAndCancellation(t *testing.T) {
	task := d.Task{Name: "fixture", Probe: func(ctx context.Context) []d.Finding {
		<-ctx.Done()
		return nil
	}}
	result := Run(context.Background(), []d.Check{task}, 1, 10*time.Millisecond)
	if len(result) != 1 || result[0].Code != "SYS000" {
		t.Fatalf("missing timeout result: %+v", result)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := Run(ctx, []d.Check{task}, 1, time.Second); len(got) != 0 {
		t.Fatalf("started a check after cancellation: %+v", got)
	}
}

func BenchmarkScheduling(b *testing.B) {
	tasks := make([]d.Check, 16)
	for j := range tasks {
		tasks[j] = d.Task{Name: "fixture", Probe: func(context.Context) []d.Finding { return nil }}
	}
	b.ReportAllocs()
	for b.Loop() {
		Run(b.Context(), tasks, 4, time.Second)
	}
}
