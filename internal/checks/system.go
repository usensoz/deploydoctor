package checks

import (
	"context"
	"fmt"
	"io"
	"runtime"
	"strings"

	d "github.com/usensoz/deploydoctor/internal/diagnostics"
)

func (i Inputs) system(ctx context.Context) []d.Finding {
	r := i.Host.Resources(ctx)
	result := one(d.New("SYS001", d.Pass, "Operating system and CPU", fmt.Sprintf("%s/%s, %d logical CPUs visible to Go", runtime.GOOS, runtime.GOARCH, r.CPUs), "", ""))
	for _, m := range []struct {
		code, name string
		bytes      uint64
		known      bool
	}{
		{"SYS002", "Available memory", r.Memory, r.MemoryKnown},
		{"SYS003", "Free project volume space", r.Disk, r.DiskKnown},
	} {
		if !m.known {
			result = append(result, d.New(m.code, d.Skip, m.name, "Platform metric unavailable.", "", "Check the resource using the host monitoring tools."))
			continue
		}
		sev := d.Pass
		cause, fix := "", ""
		if m.bytes < 128*1024*1024 {
			sev = d.Warn
			cause = "Available capacity is below the generic 128 MiB threshold."
			fix = "Compare free capacity with the application's documented requirements."
		}
		result = append(result, d.New(m.code, sev, m.name, fmt.Sprintf("%d MiB", m.bytes/(1024*1024)), cause, fix))
	}
	dir, err := i.Root.Open(".")
	if err != nil {
		return append(result, d.New("SYS004", d.Fail, "Project directory is inaccessible", "Could not open the selected directory.", "The current account may lack access.", "Check directory permissions."))
	}
	defer dir.Close()
	_, readErr := dir.ReadDir(1)
	if readErr != nil && readErr != io.EOF {
		return append(result, d.New("SYS004", d.Fail, "Project directory cannot be listed", "Directory enumeration failed.", "The current account may lack read access.", "Check directory permissions."))
	}
	return append(result, d.New("SYS004", d.Pass, "Project directory is readable", "Opened the project directory and checked enumeration.", "", ""))
}
func (i Inputs) processes(ctx context.Context, expected string) []d.Finding {
	processes, complete := i.Host.Processes(ctx)
	out := []d.Finding{}
	seen := map[string]int32{}
	for _, p := range processes {
		if seen[p.Name] == 0 || p.PID < seen[p.Name] {
			seen[p.Name] = p.PID
		}
	}
	if expected != "" {
		name := strings.TrimSuffix(strings.ToLower(expected), ".exe")
		switch {
		case seen[name] > 0:
			out = append(out, d.New("SYS005", d.Pass, "Configured process is running", fmt.Sprintf("Matched PID %d.", seen[name]), "", ""))
		case !complete:
			out = append(out, d.New("SYS005", d.Skip, "Configured process could not be verified", "Process enumeration was incomplete.", "", "Check process status in the service manager."))
		default:
			out = append(out, related(d.New("SYS005", d.Fail, "Configured process was not found", "No matching process name was visible.", "The service may be stopped, named differently, or hidden by host permissions.", "Check the service manager and startup logs."), "application", "process"))
		}
	}
	count := 0
	for _, name := range []string{"nginx", "caddy", "apache2", "httpd"} {
		if pid := seen[name]; pid > 0 {
			count++
			out = append(out, d.New("SYS006", d.Pass, "Reverse proxy process detected", fmt.Sprintf("%s, PID %d", name, pid), "", ""))
		}
	}
	if count == 0 {
		out = append(out, d.New("SYS006", d.Skip, "No supported reverse proxy process observed", "No visible Nginx, Caddy or Apache process matched.", "", "Use an explicit HTTP endpoint or TCP upstream target to test the proxy path."))
	}
	return out
}
