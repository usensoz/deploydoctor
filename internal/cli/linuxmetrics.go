package cli

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// procText is only called for fixed kernel interfaces or paths underneath an
// os.Root. Pseudo-files may advertise a length of zero.
func procText(r *os.Root, path string) string {
	f, e := r.Open(path)
	if e != nil {
		return ""
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil || len(b) > 65536 {
		return ""
	}
	return strings.TrimSpace(string(b))
}
func linuxMetrics(m map[string]any) {
	proc, e := os.OpenRoot("/proc")
	if e != nil {
		return
	}
	defer proc.Close()
	for _, line := range strings.Split(procText(proc, "pressure/memory"), "\n") {
		v := strings.Fields(line)
		if len(v) < 2 || v[0] != "some" {
			continue
		}
		for _, p := range v[1:] {
			if x, ok := strings.CutPrefix(p, "avg10="); ok {
				if n, e := strconv.ParseFloat(x, 64); e == nil {
					m["os_memory_pressure_some_avg10_percent"] = n
				}
			}
		}
	}
	if parts := strings.Fields(procText(proc, "loadavg")); len(parts) >= 4 {
		running, _, _ := strings.Cut(parts[3], "/")
		if n, e := strconv.Atoi(running); e == nil {
			m["runnable_tasks"] = n
		}
	}
	for _, key := range []string{"pswpin", "pswpout"} {
		sc := bufio.NewScanner(strings.NewReader(procText(proc, "vmstat")))
		for sc.Scan() {
			p := strings.Fields(sc.Text())
			if len(p) == 2 && p[0] == key {
				if n, e := strconv.ParseUint(p[1], 10, 64); e == nil {
					m["os_"+key+"_pages_total"] = n
				}
			}
		}
	}
	hierarchy, e := os.OpenRoot("/sys/fs/cgroup")
	if e != nil {
		return
	}
	defer hierarchy.Close()
	for _, line := range strings.Split(procText(proc, "self/cgroup"), "\n") {
		p, ok := strings.CutPrefix(line, "0::/")
		if !ok {
			continue
		}
		if p == "" {
			p = "."
		}
		if !filepath.IsLocal(p) {
			continue
		}
		// The hierarchy must expose this exact group. No parent limit is inferred.
		for _, key := range []string{"memory.max", "memory.current"} {
			raw := procText(hierarchy, filepath.Join(p, key))
			if n, e := strconv.ParseUint(raw, 10, 64); e == nil {
				m["cgroup_v2_"+strings.ReplaceAll(key, ".", "_")+"_bytes"] = n
			} else if raw == "max" {
				m["cgroup_v2_memory_max"] = "unlimited at this level"
			}
		}
	}
}
