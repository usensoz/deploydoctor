package platform

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
)

type Resources struct {
	CPUs        int
	Memory      uint64
	Disk        uint64
	MemoryKnown bool
	DiskKnown   bool
}

type Process struct {
	PID  int32
	Name string
}

type Host struct {
	Project string
}

func (h Host) Resources(ctx context.Context) Resources {
	result := Resources{CPUs: runtime.NumCPU()}
	if memory, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		result.Memory, result.MemoryKnown = memory.Available, true
	}
	if space, err := disk.UsageWithContext(ctx, h.Project); err == nil {
		result.Disk, result.DiskKnown = space.Free, true
	}
	return result
}

func normalizedProcess(name string) string {
	return strings.TrimSuffix(strings.ToLower(filepath.Base(name)), ".exe")
}

var ErrUnavailable = errors.New("trusted executable unavailable")

// Command resolves only absolute PATH entries outside the scanned project,
// never invokes a shell, and gives the child a small environment.
func (h Host) Command(ctx context.Context, name string, args ...string) (string, error) {
	executable, err := h.executable(name)
	if err != nil {
		return "", err
	}
	return run(ctx, executable, true, args...)
}

func run(ctx context.Context, executable string, includeStderr bool, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Dir = filepath.Dir(executable)
	cmd.Env = safeEnvironment()
	cmd.WaitDelay = 200 * time.Millisecond
	var output limitedOutput
	cmd.Stdout = &output
	if includeStderr {
		cmd.Stderr = &output
	}
	err := cmd.Run()
	if output.overflow && err == nil {
		err = errors.New("command output exceeds limit")
	}
	return output.String(), err
}

func (h Host) executable(name string) (string, error) {
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	project, _ := filepath.EvalSymlinks(h.Project)
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if !filepath.IsAbs(dir) || (runtime.GOOS == "windows" && strings.EqualFold(filepath.Base(dir), "WindowsApps")) {
			continue
		}
		path := filepath.Join(dir, name)
		real, err := filepath.EvalSymlinks(path)
		if err != nil || inside(h.Project, path) || inside(project, real) {
			continue
		}
		if info, err := os.Stat(real); err == nil && info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode().Perm()&0111 != 0) {
			return real, nil
		}
	}
	return "", ErrUnavailable
}
func inside(root, path string) bool {
	if root == "" {
		return false
	}
	// A scan rooted at an entire volume cannot classify PATH binaries as external.
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
func safeEnvironment() []string {
	result := []string{"LANG=C", "LC_ALL=C", "GOENV=off", "GOTOOLCHAIN=local", "GOTELEMETRY=off", "DOTNET_CLI_TELEMETRY_OPTOUT=1", "DOTNET_NOLOGO=1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1"}
	for _, key := range []string{"SYSTEMROOT", "WINDIR", "TEMP", "TMP"} {
		if value, ok := os.LookupEnv(key); ok {
			result = append(result, key+"="+value)
		}
	}
	return result
}

type limitedOutput struct {
	bytes.Buffer
	overflow bool
}

func (b *limitedOutput) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := 64*1024 - b.Len(); remaining > 0 {
		_, _ = b.Buffer.Write(p[:min(remaining, n)])
		b.overflow = b.overflow || n > remaining
	} else if n > 0 {
		b.overflow = true
	}
	return n, nil
}
