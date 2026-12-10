package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/usensoz/deploydoctor/internal/config"
	"github.com/usensoz/deploydoctor/internal/discovery"
	"go.yaml.in/yaml/v3"
)

func emit(w io.Writer, v any) int {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	if e.Encode(v) != nil {
		return 3
	}
	return 0
}
func projectCommand(ctx context.Context, cmd string, args []string, out, stderr io.Writer) int {
	flags := flag.NewFlagSet(cmd, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("path", ".", "project directory")
	format := flags.String("format", "json", "graph output")
	asJSON := flags.Bool("json", false, "JSON inventory")
	affected := flags.String("affected", "", "reverse dependency traversal")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return problem(stderr, "invalid project arguments")
	}
	root, err := os.OpenRoot(*path)
	if err != nil {
		return problem(stderr, "cannot open project")
	}
	defer root.Close()
	inv := discovery.Inspect(ctx, root)
	g := discovery.Build(inv)
	switch cmd {
	case "graph":
		if *affected != "" {
			exists := false
			for _, n := range g.Nodes {
				if n.ID == *affected {
					exists = true
				}
			}
			if !exists {
				return problem(stderr, "unknown node")
			}
			if emit(out, g.Affected(*affected)) != 0 {
				return 3
			}
		} else {
			switch *format {
			case "json":
				if emit(out, g) != 0 {
					return 3
				}
			case "mermaid", "dot":
				if g.Render(out, *format) != nil {
					return 3
				}
			default:
				return problem(stderr, "invalid graph format")
			}
		}
	case "init":
		if !inv.Complete {
			return problem(stderr, "incomplete inventory; inspect issues before init")
		}
		suggestion := inv.Suggested(config.Defaults())
		data, err := yaml.Marshal(map[string]any{"runtime": suggestion.Runtime})
		if err != nil {
			return 3
		}
		file, err := root.OpenFile("deploydoctor.yaml", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return problem(stderr, "could not create deploydoctor.yaml exclusively")
		}
		_, err = file.Write(data)
		closeErr := file.Close()
		if err != nil || closeErr != nil {
			return 3
		}
	case "inspect":
		if *asJSON {
			if emit(out, inv) != 0 {
				return 3
			}
		} else {
			var b strings.Builder
			for _, f := range inv.Facts {
				fmt.Fprintf(&b, "%s  %s  %s %s\n", f.Source, f.Kind, f.Name, f.Detail)
			}
			for _, v := range inv.Issues {
				fmt.Fprintf(&b, "%s  incomplete: %s\n", v.Source, v.Message)
			}
			if _, err := io.WriteString(out, b.String()); err != nil {
				return 3
			}
		}
	}
	if !inv.Complete {
		return 3
	}
	return 0
}
