// Package plugin runs explicitly selected local executables using a versioned JSON protocol.
package plugin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"

	"github.com/usensoz/deploydoctor/internal/security"
)

var namePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
var codePattern = regexp.MustCompile(`^[A-Z]{2,8}[0-9]{3}$`)
var invalid = errors.New("invalid plugin manifest, executable or protocol response")

type Manifest struct {
	Protocol   int    `json:"protocol"`
	Name       string `json:"name"`
	Executable string `json:"executable"`
	Capability string `json:"capability"`
}
type Registration struct {
	Manifest Manifest
	Path     string
	Digest   string
}
type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
}
type Response struct {
	Protocol int       `json:"protocol"`
	Findings []Finding `json:"findings"`
}

func ValidName(n string) bool { return namePattern.MatchString(n) }
func Inspect(path string) (Registration, error) {
	var r Registration
	dir, e := filepath.Abs(filepath.Dir(path))
	if e != nil {
		return r, invalid
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return r, invalid
	}
	defer root.Close()
	data, e := security.Read(root, filepath.Base(path))
	if e != nil {
		return r, invalid
	}
	m := Manifest{}
	if json.Unmarshal(data, &m) != nil || m.Protocol != 1 || !ValidName(m.Name) || !regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`).MatchString(m.Executable) || m.Capability != "local-observation" {
		return r, invalid
	}
	f, e := security.Open(root, m.Executable)
	if e != nil {
		return r, invalid
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, (64<<20)+1))
	if e != nil || n > 64<<20 {
		return r, invalid
	}
	return Registration{m, filepath.Join(dir, filepath.Base(path)), hex.EncodeToString(h.Sum(nil))}, nil
}

type output struct{ data bytes.Buffer }

func (b *output) Write(p []byte) (int, error) {
	if len(p) > 65536-b.data.Len() {
		return 0, invalid
	}
	return b.data.Write(p)
}
func Run(ctx context.Context, r Registration) (Response, error) {
	var result Response
	fresh, e := Inspect(r.Path)
	if e != nil || fresh != r {
		return result, invalid
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cwd, e := os.MkdirTemp("", "deploydoctor-plugin-")
	if e != nil {
		return result, e
	}
	defer os.RemoveAll(cwd)
	cmd := exec.CommandContext(ctx, filepath.Join(filepath.Dir(r.Path), r.Manifest.Executable))
	cmd.Dir = cwd
	cmd.Env = []string{"LANG=C"}
	if v := os.Getenv("SYSTEMROOT"); v != "" {
		cmd.Env = append(cmd.Env, "SYSTEMROOT="+v)
	}
	cmd.Stdin = bytes.NewBufferString("{\"protocol\":1,\"operation\":\"observe\"}\n")
	var out output
	cmd.Stdout = &out
	cmd.WaitDelay = 200 * time.Millisecond
	if cmd.Run() != nil || json.Unmarshal(out.data.Bytes(), &result) != nil || result.Protocol != 1 || len(result.Findings) > 64 {
		return Response{}, invalid
	}
	for _, f := range result.Findings {
		if !codePattern.MatchString(f.Code) || (f.Severity != "pass" && f.Severity != "warn" && f.Severity != "fail" && f.Severity != "skip") {
			return Response{}, invalid
		}
	}
	return result, nil
}
