package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/usensoz/deploydoctor/internal/checks"
	"github.com/usensoz/deploydoctor/internal/config"
	d "github.com/usensoz/deploydoctor/internal/diagnostics"
	"github.com/usensoz/deploydoctor/internal/discovery"
	"github.com/usensoz/deploydoctor/internal/engine"
	"github.com/usensoz/deploydoctor/internal/platform"
	"github.com/usensoz/deploydoctor/internal/report"
	"github.com/usensoz/deploydoctor/internal/rules"
)

const usage = `DeployDoctor — Don't just detect failures. Understand them.

Usage:
  deploydoctor inspect [--path DIR] [--json]
  deploydoctor graph [--format json|dot|mermaid] [--affected ID]
  deploydoctor init [--path DIR]
  deploydoctor scan [--auto] [--path DIR] [--only LIST] [--timeout 5s]
                    [--allow-network] [--json] [--no-color]
  deploydoctor port [--timeout 5s] [--json] [--no-color] PORT
  deploydoctor dns  [--timeout 5s] [--json] [--no-color] HOST
  deploydoctor tls  [--timeout 5s] [--json] [--no-color] HOST[:PORT]
  deploydoctor explain CODE
  deploydoctor diagnose [--json] [--log FILE] [--baseline NAME]
  deploydoctor audit config|security|performance [--path DIR]
  deploydoctor metrics [--json]
  deploydoctor watch [--interval 10s] [--only LIST] [--samples N]
  deploydoctor incident record|list|show|stop|replay|export|delete [OPTIONS] [ID]
  deploydoctor baseline create|list|show|compare|delete [OPTIONS] [NAME] [OTHER]
  deploydoctor diff REPORT_A REPORT_B
  deploydoctor dashboard [--listen 127.0.0.1:0]
  deploydoctor logs analyze FILE
  deploydoctor bundle create REPORT NEW_ARCHIVE
  deploydoctor bundle inspect|verify ARCHIVE
  deploydoctor remediate
  deploydoctor plugin list|validate|register|remove|run [OPTIONS] [NAME_OR_MANIFEST]
  deploydoctor report|ci [--format terminal|json|markdown|html|sarif] [--only LIST]
  deploydoctor version
  deploydoctor help

Scan categories: system,runtime,network,tls,env,database,smtp,docker
Flags for single-target commands may also follow the target.
Exit codes: 0 completed, 1 check failed, 2 usage/config, 3 incomplete/output error.
`

type outputFlags struct {
	json    bool
	noColor bool
	timeout time.Duration
}

func (f *outputFlags) bind(flags *flag.FlagSet) {
	flags.BoolVar(&f.json, "json", false, "write a JSON report")
	flags.BoolVar(&f.noColor, "no-color", false, "disable ANSI colors")
	flags.DurationVar(&f.timeout, "timeout", 0, "override the per-probe timeout")
}

func Run(ctx context.Context, args []string, stdout, stderr io.Writer, version string) int {
	if len(args) > 0 {
		switch args[0] {
		case "diagnose", "remediate", "report", "ci", "watch", "incident", "baseline", "diff", "metrics", "audit", "dashboard", "logs", "bundle", "plugin":
			return investigation(ctx, args, stdout, stderr, version)
		}
	}
	return runScan(ctx, args, stdout, stderr, version, nil)
}
func runScan(ctx context.Context, args []string, stdout, stderr io.Writer, version string, consume func(report.Report) int) int {
	if len(args) == 0 || (len(args) == 1 && slices.Contains([]string{"help", "-h", "--help"}, args[0])) {
		if _, err := io.WriteString(stdout, usage); err != nil {
			return 3
		}
		return 0
	}
	cmd := args[0]
	args = args[1:]
	switch cmd {
	case "inspect", "graph", "init":
		return projectCommand(ctx, cmd, args, stdout, stderr)
	case "version":
		if len(args) != 0 {
			return problem(stderr, "version takes no arguments")
		}
		if _, err := fmt.Fprintf(stdout, "DeployDoctor v%s\n", version); err != nil {
			return 3
		}
		return 0
	case "explain":
		if len(args) != 1 {
			return problem(stderr, "explain requires one diagnostic code")
		}
		code := strings.ToUpper(args[0])
		info, ok := rules.Catalog[code]
		if !ok {
			return problem(stderr, "unknown diagnostic code")
		}
		if _, err := fmt.Fprintf(stdout, "%s — %s\n", code, info); err != nil {
			return 3
		}
		return 0
	case "scan", "port", "dns", "tls":
	default:
		return problem(stderr, "unknown command")
	}
	flags := flag.NewFlagSet(cmd, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var f outputFlags
	f.bind(flags)
	var project, only string
	var allowNetwork, auto bool
	discoveryComplete := true
	var target string
	if cmd == "scan" {
		flags.BoolVar(&auto, "auto", false, "infer root runtime constraints")
		flags.StringVar(&project, "path", ".", "project directory")
		flags.StringVar(&only, "only", "", "comma-separated categories")
		flags.BoolVar(&allowNetwork, "allow-network", false, "authorize configured network targets")
	} else if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		target, args = args[0], args[1:]
	}
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			if _, err = io.WriteString(stdout, usage); err != nil {
				return 3
			}
			return 0
		}
		return problem(stderr, "invalid command flags (see deploydoctor help)")
	}
	timeoutSet := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "timeout" {
			timeoutSet = true
		}
	})
	if timeoutSet && !config.ValidTimeout(f.timeout) {
		return problem(stderr, "timeout must be 1ms to 2m")
	}
	var tasks []d.Check
	c := config.Defaults()
	inputs := checks.Inputs{Net: checks.DefaultNetwork()}
	if cmd == "scan" {
		if flags.NArg() != 0 {
			return problem(stderr, "scan does not accept positional arguments")
		}
		path, err := filepath.Abs(project)
		if err != nil {
			return problem(stderr, "invalid project path")
		}
		root, err := os.OpenRoot(path)
		if err != nil {
			return problem(stderr, "could not open the project directory")
		}
		defer root.Close()
		c, err = config.Load(root)
		if err != nil {
			return problem(stderr, err.Error())
		}
		if auto {
			inv := discovery.Inspect(ctx, root)
			c = inv.Suggested(c)
			discoveryComplete = inv.Complete
		}
		categories, ok := parseOnly(only)
		if !ok {
			return problem(stderr, "unknown or repeated --only category")
		}
		inputs.Root, inputs.Host, inputs.AllowNetwork = root, platform.Host{Project: path}, allowNetwork
		tasks = checks.Tasks(c, inputs, categories)
		if len(tasks) == 0 {
			return problem(stderr, "no checks selected or configured for the requested categories")
		}
	} else {
		if target == "" && flags.NArg() == 1 {
			target = flags.Arg(0)
		} else if target == "" || flags.NArg() != 0 {
			return problem(stderr, "command requires one target")
		}
		cwd, _ := os.Getwd()
		inputs.Host = platform.Host{Project: cwd}
		var probe func(context.Context) []d.Finding
		switch cmd {
		case "port":
			port, err := strconv.Atoi(target)
			if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != target {
				return problem(stderr, "port must be an integer from 1 to 65535")
			}
			probe = func(ctx context.Context) []d.Finding {
				return inputs.Port(ctx, config.Port{Number: port, Expect: "free"})
			}
		case "dns":
			if !config.Hostname(target) || net.ParseIP(target) != nil {
				return problem(stderr, "DNS requires a valid hostname")
			}
			probe = func(ctx context.Context) []d.Finding { return inputs.DNS(ctx, target) }
		case "tls":
			if config.Hostname(target) {
				target = net.JoinHostPort(target, "443")
			}
			if !config.Address(target) {
				return problem(stderr, "TLS requires a hostname or host:port")
			}
			probe = func(ctx context.Context) []d.Finding { return inputs.TLS(ctx, target) }
		}
		tasks = []d.Check{d.Task{Name: cmd, Probe: probe}}
	}
	if timeoutSet {
		c.Timeout = f.timeout
	}
	scan, cancel := context.WithTimeout(ctx, c.ScanTimeout)
	defer cancel()
	findings := engine.Run(scan, tasks, c.Workers, c.Timeout)
	complete := scan.Err() == nil && discoveryComplete
	for _, finding := range findings {
		if finding.Code == "SYS000" {
			complete = false
		}
	}
	r := report.New(version, findings, rules.Correlate(findings), complete)
	if consume != nil {
		return consume(r)
	}
	color, restore := terminalColor(stdout, f.noColor || f.json)
	defer restore()
	if err := r.Write(stdout, f.json, color); err != nil {
		return 3
	}
	if !r.Complete {
		return 3
	}
	if r.Summary.Failed != 0 {
		return 1
	}
	return 0
}
func problem(stderr io.Writer, message string) int {
	fmt.Fprintln(stderr, "deploydoctor:", message)
	return 2
}
func parseOnly(s string) ([]string, bool) {
	if s == "" {
		return nil, true
	}
	result := []string{}
	for _, raw := range strings.Split(s, ",") {
		category := strings.TrimSpace(raw)
		if !slices.Contains(config.Categories, category) || slices.Contains(result, category) {
			return nil, false
		}
		result = append(result, category)
	}
	return result, true
}
