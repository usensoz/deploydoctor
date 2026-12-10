package cli

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/usensoz/deploydoctor/internal/bundle"
	"github.com/usensoz/deploydoctor/internal/logs"
	"github.com/usensoz/deploydoctor/internal/plugin"
	"github.com/usensoz/deploydoctor/internal/security"
)

func openInput(path string) (*os.File, error) {
	root, e := os.OpenRoot(filepath.Dir(path))
	if e != nil {
		return nil, e
	}
	defer root.Close()
	return security.Open(root, filepath.Base(path))
}
func extensionCommand(ctx context.Context, cmd, sub string, args []string, o options, out, stderr io.Writer, v string) int {
	if cmd == "plugin" {
		return pluginCommand(ctx, sub, args, o, out, stderr)
	}
	if cmd == "logs" {
		if sub != "analyze" || len(args) != 1 {
			return problem(stderr, "logs analyze requires one file")
		}
		file, e := openInput(args[0])
		if e != nil {
			return problem(stderr, "log unavailable")
		}
		defer file.Close()
		result, e := logs.Analyze(ctx, file)
		if e != nil {
			return problem(stderr, "log limit reached or read failed")
		}
		return emit(out, result)
	}
	if sub == "create" {
		if len(args) != 2 {
			return problem(stderr, "bundle create requires a selected JSON report and an unused archive path")
		}
		r, e := readReport(args[0])
		if e != nil {
			return problem(stderr, "invalid report")
		}
		extras, err := attachments(ctx, o, r)
		if err != nil {
			return problem(stderr, "selected evidence is unavailable or exceeds limits")
		}
		file, e := os.OpenFile(args[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return problem(stderr, "cannot create archive exclusively")
		}
		e = bundle.Write(file, r, extras)
		ce := file.Close()
		if e != nil || ce != nil {
			os.Remove(args[1])
			return 3
		}
		return 0
	}
	if len(args) != 1 || sub != "inspect" && sub != "verify" {
		return problem(stderr, "bundle inspect or verify requires an archive")
	}
	file, e := openInput(args[0])
	if e != nil {
		return problem(stderr, "archive unavailable")
	}
	defer file.Close()
	s, e := file.Stat()
	if e != nil {
		return 3
	}
	manifest, e := bundle.Verify(file, s.Size())
	if e != nil {
		return problem(stderr, "archive failed validation")
	}
	return emit(out, manifest)
}
func pluginCommand(ctx context.Context, sub string, args []string, o options, out, stderr io.Writer) int {
	if sub == "validate" {
		if len(args) != 1 {
			return problem(stderr, "manifest path required")
		}
		r, e := plugin.Inspect(args[0])
		if e != nil {
			return problem(stderr, "plugin validation failed")
		}
		return emit(out, r.Manifest)
	}
	p, e := statePath(o)
	if e != nil {
		return problem(stderr, "registry unavailable")
	}
	dir := filepath.Join(p, "plugins")
	if e = os.MkdirAll(dir, 0700); e != nil {
		return 3
	}
	s, e := os.Lstat(dir)
	if e != nil || !s.IsDir() || filepath.Separator == '/' && s.Mode().Perm()&0077 != 0 {
		return problem(stderr, "registry must be private")
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return 3
	}
	defer root.Close()
	if sub == "list" && len(args) == 0 {
		h, e := root.Open(".")
		if e != nil {
			return 3
		}
		defer h.Close()
		entries, e := h.ReadDir(65)
		if len(entries) > 64 || e != nil && e != io.EOF {
			return 3
		}
		names := []string{}
		for _, f := range entries {
			n, ok := strings.CutSuffix(f.Name(), ".json")
			if ok && plugin.ValidName(n) && f.Type().IsRegular() {
				names = append(names, n)
			}
		}
		slices.Sort(names)
		return emit(out, names)
	}
	if len(args) != 1 {
		return problem(stderr, "one plugin name or manifest required")
	}
	if sub == "register" {
		r, e := plugin.Inspect(args[0])
		if e != nil {
			return problem(stderr, "plugin validation failed")
		}
		h, e := root.Open(".")
		if e != nil {
			return 3
		}
		entries, e := h.ReadDir(65)
		h.Close()
		if len(entries) >= 64 || e != nil && e != io.EOF {
			return problem(stderr, "registry quota reached")
		}
		f, e := root.OpenFile(r.Manifest.Name+".json", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return problem(stderr, "registration already exists or is unavailable")
		}
		e = json.NewEncoder(f).Encode(r)
		ce := f.Close()
		if e != nil || ce != nil {
			return 3
		}
		return 0
	}
	if !plugin.ValidName(args[0]) {
		return problem(stderr, "invalid plugin name")
	}
	name := args[0] + ".json"
	if sub == "remove" {
		if root.Remove(name) != nil {
			return problem(stderr, "could not remove registration")
		}
		return 0
	}
	if sub != "run" {
		return problem(stderr, "unknown plugin operation")
	}
	data, e := security.Read(root, name)
	var r plugin.Registration
	if e != nil || json.Unmarshal(data, &r) != nil || r.Manifest.Name != args[0] {
		return problem(stderr, "registration unavailable")
	}
	result, e := plugin.Run(ctx, r)
	if e != nil {
		return problem(stderr, "plugin execution failed or executable changed")
	}
	return emit(out, result)
}
