package platform

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const procLimit = 4096

func pids() ([]string, bool) {
	proc, err := os.Open("/proc")
	if err != nil {
		return nil, false
	}
	defer proc.Close()
	entries, err := proc.Readdirnames(procLimit + 1)
	return entries[:min(len(entries), procLimit)], (err == nil || err == io.EOF) && len(entries) <= procLimit
}
func (h Host) Processes(ctx context.Context) ([]Process, bool) {
	entries, complete := pids()
	out := []Process{}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return out, false
		}
		pid, err := strconv.ParseInt(entry, 10, 32)
		if err != nil || pid < 1 {
			continue
		}
		content, err := os.ReadFile(filepath.Join("/proc", entry, "comm"))
		if err != nil {
			if !os.IsNotExist(err) {
				complete = false
			}
			continue
		}
		out = append(out, Process{int32(pid), normalizedProcess(strings.TrimSuffix(string(content), "\n"))})
	}
	return out, complete
}
func (h Host) PortOwners(ctx context.Context, port int) []int32 {
	inodes := map[string]bool{}
	hexPort := strings.ToUpper(strconv.FormatInt(int64(port), 16))
	portSuffix := []byte(":" + strings.Repeat("0", 4-len(hexPort)) + hexPort)
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(io.LimitReader(file, 2*1024*1024))
		for scanner.Scan() && ctx.Err() == nil {
			fieldIndex := 0
			for field := range bytes.FieldsSeq(scanner.Bytes()) {
				if (fieldIndex == 1 && !bytes.HasSuffix(field, portSuffix)) || (fieldIndex == 3 && !bytes.Equal(field, []byte("0A"))) {
					break
				}
				if fieldIndex == 9 {
					inodes["socket:["+string(field)+"]"] = true
					break
				}
				fieldIndex++
			}
		}
		file.Close()
	}
	if len(inodes) == 0 {
		return nil
	}
	entries, _ := pids()
	owners := []int32{}
	budget := 32768
	for _, entry := range entries {
		if budget <= 0 || ctx.Err() != nil {
			break
		}
		pid, err := strconv.ParseInt(entry, 10, 32)
		if err != nil || pid < 1 {
			continue
		}
		path := filepath.Join("/proc", entry, "fd")
		dir, err := os.Open(path)
		if err != nil {
			continue
		}
		fds, _ := dir.Readdirnames(min(2048, budget))
		dir.Close()
		budget -= len(fds)
		for _, fd := range fds {
			if ctx.Err() != nil {
				break
			}
			link, _ := os.Readlink(filepath.Join(path, fd))
			if inodes[link] {
				owners = append(owners, int32(pid))
				break
			}
		}
	}
	slices.Sort(owners)
	return owners
}
