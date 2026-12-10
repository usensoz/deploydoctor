package cli

import (
	"context"
	"io"
	"os"
	"runtime"
	"slices"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
	"github.com/usensoz/deploydoctor/internal/discovery"
	"github.com/usensoz/deploydoctor/internal/security"
)

func measure(ctx context.Context, o options, out, stderr io.Writer) int {
	if fi, e := os.Stat(o.path); e != nil || !fi.IsDir() {
		return problem(stderr, "invalid project directory")
	}
	return emit(out, measurements(ctx, o.path))
}
func measurements(ctx context.Context, path string) map[string]any {
	m := map[string]any{"at": time.Now().UTC(), "scope": "OS-visible resources", "platform": runtime.GOOS}
	unknown := []string{}
	before, netErr := gnet.IOCountersWithContext(ctx, false)
	started := time.Now()
	if c, e := cpu.PercentWithContext(ctx, 200*time.Millisecond, false); e == nil && len(c) > 0 {
		m["cpu_percent"] = c[0]
	} else {
		unknown = append(unknown, "cpu_percent")
	}
	if v, e := mem.VirtualMemoryWithContext(ctx); e == nil {
		m["available_bytes"] = v.Available
		m["total_memory_bytes"] = v.Total
	} else {
		unknown = append(unknown, "memory")
	}
	if v, e := disk.UsageWithContext(ctx, path); e == nil {
		m["disk_free_bytes"] = v.Free
	} else {
		unknown = append(unknown, "disk")
	}
	if v, e := load.AvgWithContext(ctx); e == nil {
		m["load_1m"] = v.Load1
	} else {
		unknown = append(unknown, "load")
	}
	if v, e := mem.SwapMemoryWithContext(ctx); e == nil {
		m["swap_used_bytes"] = v.Used
	} else {
		unknown = append(unknown, "swap")
	}
	if v, e := gnet.IOCountersWithContext(ctx, false); e == nil && len(v) > 0 {
		if netErr == nil && len(before) > 0 && v[0].BytesRecv >= before[0].BytesRecv && v[0].BytesSent >= before[0].BytesSent {
			delta := time.Since(started).Seconds()
			if delta > 0 {
				m["network_receive_bytes_per_second"] = float64(v[0].BytesRecv-before[0].BytesRecv) / delta
				m["network_send_bytes_per_second"] = float64(v[0].BytesSent-before[0].BytesSent) / delta
			}
		}
		m["network_received_bytes_total"] = v[0].BytesRecv
		m["network_sent_bytes_total"] = v[0].BytesSent
	} else {
		unknown = append(unknown, "network")
	}
	if proc, e := process.NewProcessWithContext(ctx, int32(os.Getpid())); e == nil {
		if v, e := proc.MemoryInfoWithContext(ctx); e == nil {
			m["deploydoctor_rss_bytes"] = v.RSS
		}
	}
	if v, e := disk.IOCountersWithContext(ctx); e == nil {
		var read, write uint64
		for _, d := range v {
			read += d.ReadBytes
			write += d.WriteBytes
		}
		m["os_device_read_bytes_total"] = read
		m["os_device_write_bytes_total"] = write
	} else {
		unknown = append(unknown, "device_io")
	}
	if runtime.GOOS == "linux" {
		linuxMetrics(m)
	}
	m["unavailable"] = unknown
	return m
}
func securityAudit(ctx context.Context, root *os.Root, inv discovery.Inventory) []discovery.Issue {
	issues := []discovery.Issue{}
	for _, f := range inv.Facts {
		if f.Kind == "security" {
			issues = append(issues, discovery.Issue{Source: f.Source, Message: f.Name + ": " + f.Detail})
		}
	}
	for _, p := range []string{".env", "deploydoctor.yaml"} {
		if s, e := root.Lstat(p); e == nil && runtime.GOOS != "windows" && s.Mode().IsRegular() && s.Mode().Perm()&0002 != 0 {
			issues = append(issues, discovery.Issue{Source: p, Message: "world-writable file"})
		}
	}
	if n, e := security.SensitiveTrackedPaths(ctx, root); e == nil && n > 0 {
		issues = append(issues, discovery.Issue{Source: ".git/index", Message: "tracked sensitive filename pattern"})
	}
	slices.SortFunc(issues, func(a, b discovery.Issue) int {
		if a.Source < b.Source {
			return -1
		}
		if a.Source > b.Source {
			return 1
		}
		return 0
	})
	return issues
}
