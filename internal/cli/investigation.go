package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/usensoz/deploydoctor/internal/discovery"
	"github.com/usensoz/deploydoctor/internal/report"
)

type options struct {
	path, only, format, threshold, store, name, listen, log, baseline, include, incident string
	interval, duration                                                                   time.Duration
	network, json                                                                        bool
	samples                                                                              int
	tolerance                                                                            uint64
	quota, sessions                                                                      int
	retention                                                                            time.Duration
}

func (o options) sample(ctx context.Context, stderr io.Writer, v string) (report.Report, int) {
	args := []string{"scan", "--path", o.path, "--only", o.only}
	if o.network {
		args = append(args, "--allow-network")
	}
	var r report.Report
	status := runScan(ctx, args, io.Discard, stderr, v, func(value report.Report) int { r = value; return 0 })
	return r, status
}
func investigation(ctx context.Context, args []string, out, stderr io.Writer, v string) int {
	cmd := args[0]
	args = args[1:]
	sub := ""
	switch cmd {
	case "incident", "audit", "baseline", "logs", "bundle", "plugin":
		if len(args) == 0 {
			return problem(stderr, "subcommand required")
		}
		sub = args[0]
		args = args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o options
	fs.StringVar(&o.path, "path", ".", "project directory")
	fs.StringVar(&o.only, "only", "", "scan categories")
	fs.StringVar(&o.format, "format", "terminal", "report format")
	fs.StringVar(&o.threshold, "fail-on", "error", "CI severity threshold")
	fs.StringVar(&o.store, "store", "", "local state directory")
	fs.StringVar(&o.name, "name", "default", "baseline name")
	fs.StringVar(&o.listen, "listen", "127.0.0.1:0", "dashboard address")
	fs.DurationVar(&o.interval, "interval", 10*time.Second, "sampling delay")
	fs.DurationVar(&o.duration, "duration", time.Hour, "maximum recording time")
	fs.IntVar(&o.samples, "samples", 0, "maximum samples")
	fs.StringVar(&o.include, "include", "", "additional evidence selections")
	fs.StringVar(&o.incident, "incident", "", "recorded incident for bundle")
	fs.StringVar(&o.log, "log", "", "authorized local log for diagnosis")
	fs.StringVar(&o.baseline, "baseline", "", "baseline for regression diagnosis")
	fs.Uint64Var(&o.tolerance, "tolerance-mib", 256, "minimum capacity change to report")
	fs.DurationVar(&o.retention, "retention", 0, "remove finished sessions older than this age before recording")
	fs.IntVar(&o.quota, "quota-mib", 4, "recording size limit in MiB")
	fs.IntVar(&o.sessions, "session-limit", 16, "maximum retained recordings")
	fs.BoolVar(&o.network, "allow-network", false, "authorize configured targets")
	fs.BoolVar(&o.json, "json", false, "JSON output")
	if fs.Parse(args) != nil {
		return problem(stderr, "invalid command flags")
	}
	pos := fs.Args()
	if o.retention < 0 || o.quota < 1 || o.quota > 4 || o.sessions < 1 || o.sessions > 16 || o.interval < time.Second || o.interval > 24*time.Hour || o.duration <= 0 || o.duration > 24*time.Hour || o.samples < 0 || o.samples > 10000 {
		return problem(stderr, "sampling parameters outside supported bounds")
	}
	switch cmd {
	case "incident", "baseline", "diff", "watch":
		return historyCommand(ctx, cmd, sub, pos, o, out, stderr, v)
	case "logs", "bundle", "plugin":
		return extensionCommand(ctx, cmd, sub, pos, o, out, stderr, v)
	case "dashboard":
		if len(pos) != 0 {
			return problem(stderr, "unexpected dashboard arguments")
		}
		return dashboardCommand(ctx, o, out, stderr, v)
	}
	if len(pos) != 0 {
		return problem(stderr, "unexpected positional arguments")
	}
	if cmd == "audit" && sub != "performance" {
		return staticAudit(ctx, sub, o, out, stderr)
	}
	if cmd == "metrics" || cmd == "audit" {
		return measure(ctx, o, out, stderr)
	}
	if cmd == "ci" && !slices.Contains([]string{"error", "warning"}, o.threshold) {
		return problem(stderr, "invalid failure threshold")
	}
	r, status := o.sample(ctx, stderr, v)
	if status != 0 {
		return status
	}
	switch cmd {
	case "diagnose", "remediate":
		if cmd == "diagnose" {
			hs, err := diagnosis(ctx, o, r)
			if err != nil {
				return problem(stderr, "selected investigation evidence is unavailable")
			}
			if o.json {
				status = emit(out, hs)
			} else {
				if len(hs) == 0 {
					_, err := fmt.Fprintln(out, "No supported hypotheses.")
					if err != nil {
						return 3
					}
				}
				for _, h := range hs {
					if _, err := fmt.Fprintf(out, "%s  %s (%s)\n  Evidence: %v\n  Verify: %s\n", h.ID, h.Cause, h.Confidence, h.Support, h.Verify); err != nil {
						return 3
					}
				}
			}
		} else {
			status = emit(out, recommendations(r))
		}
	case "report", "ci":
		if o.json {
			o.format = "json"
		}
		if !slices.Contains([]string{"terminal", "html", "markdown", "sarif", "json"}, o.format) {
			return problem(stderr, "unsupported report format")
		}
		if err := report.Export(out, r, o.format, time.Now().UTC()); err != nil {
			return 3
		}
	}
	if status != 0 || !r.Complete {
		return 3
	}
	if r.Summary.Failed > 0 || cmd == "ci" && o.threshold == "warning" && r.Summary.Warnings > 0 {
		return 1
	}
	return 0
}

type Advice struct {
	Problem, Action, ExpectedEffect, RequiredPrivileges, Risk, Verification, Rollback string
	Evidence, Platforms                                                               []string
}

func recommendations(r report.Report) []Advice {
	plans := []Advice{}
	for _, f := range r.Findings {
		if f.Severity != "warn" && f.Severity != "fail" {
			continue
		}
		plan := Advice{Problem: f.Title, Action: f.Resolution, Evidence: f.Evidence, Platforms: []string{"windows", "linux", "darwin"}, ExpectedEffect: "Identify the source of the observed condition.", RequiredPrivileges: "Read access to the affected deployment.", Risk: "low (inspection)", Verification: "Repeat the " + f.Code + " check and compare its evidence.", Rollback: "No rollback for read-only verification."}
		switch f.Code {
		case "ENV001", "ENV002", "ENV003":
			plan.ExpectedEffect = "The service receives a single usable declaration for each required variable."
			plan.Risk = "moderate (configuration edit)"
			plan.RequiredPrivileges = "Write access to the deployment configuration or secret store."
			plan.Rollback = "Restore the previous configuration revision through the deployment system."
		case "NET001", "DKR004":
			plan.ExpectedEffect = "Identify the listener that owns the requested socket before selecting a bind address."
		case "RUN001", "RUN002":
			plan.ExpectedEffect = "Confirm a supported runtime under the service identity."
		case "TLS001", "TLS002":
			plan.ExpectedEffect = "Identify the trust, hostname or redirect configuration that prevented verification."
		}
		plans = append(plans, plan)
	}
	return plans
}
func staticAudit(ctx context.Context, sub string, o options, out, stderr io.Writer) int {
	if sub != "config" && sub != "security" {
		return problem(stderr, "unknown audit")
	}
	root, err := os.OpenRoot(o.path)
	if err != nil {
		return problem(stderr, "cannot open project")
	}
	defer root.Close()
	inv := discovery.Inspect(ctx, root)
	issues := []discovery.Issue{}
	if sub == "config" {
		issues = discovery.Audit(inv)
	} else {
		issues = append(issues, inv.Issues...)
		issues = append(issues, securityAudit(ctx, root, inv)...)
	}
	if emit(out, map[string]any{"scope": "static declarations", "complete": inv.Complete, "issues": issues}) != 0 || !inv.Complete {
		return 3
	}
	if len(issues) > 0 {
		return 1
	}
	return 0
}
