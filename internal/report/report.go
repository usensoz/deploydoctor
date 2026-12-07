package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	d "github.com/usensoz/deploydoctor/internal/diagnostics"
)

type Summary struct {
	Passed   int `json:"passed"`
	Failed   int `json:"failed"`
	Warnings int `json:"warnings"`
	Skipped  int `json:"skipped"`
}

type Report struct {
	SchemaVersion int         `json:"schema_version"`
	Version       string      `json:"version"`
	Findings      []d.Finding `json:"findings"`
	RootCauses    []d.Finding `json:"root_causes"`
	Summary       Summary     `json:"summary"`
	Complete      bool        `json:"complete"`
}

func New(version string, findings, roots []d.Finding, complete bool) Report {
	r := Report{SchemaVersion: 1, Version: version, Findings: findings, RootCauses: roots, Complete: complete}
	for _, f := range findings {
		switch f.Severity {
		case d.Pass:
			r.Summary.Passed++
		case d.Fail:
			r.Summary.Failed++
		case d.Warn:
			r.Summary.Warnings++
		case d.Skip:
			r.Summary.Skipped++
		}
	}
	return r
}
func (r Report) Write(w io.Writer, jsonMode, color bool) error {
	if jsonMode {
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(r)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "DeployDoctor v%s\n\n", r.Version)
	for _, f := range r.Findings {
		label := strings.ToUpper(string(f.Severity))
		if color {
			codes := map[d.Severity]string{d.Pass: "32", d.Fail: "31", d.Warn: "33", d.Skip: "36"}
			label = "\x1b[" + codes[f.Severity] + "m" + label + "\x1b[0m"
		}
		fmt.Fprintf(&out, "[%s] %s  %s", label, f.Code, f.Title)
		if f.Target != "" {
			fmt.Fprintf(&out, " (%s)", f.Target)
		}
		out.WriteByte('\n')
		for _, e := range f.Evidence {
			fmt.Fprintf(&out, "  %s\n", e)
		}
		if f.Severity == d.Fail || f.Severity == d.Warn {
			if f.Cause != "" {
				fmt.Fprintf(&out, "  Possible explanation: %s\n", f.Cause)
			}
			if f.Resolution != "" {
				fmt.Fprintf(&out, "  Recommendation: %s\n", f.Resolution)
			}
		}
	}
	if len(r.RootCauses) > 0 {
		out.WriteString("\nProbable root causes\n")
	}
	for _, f := range r.RootCauses {
		fmt.Fprintf(&out, "%s  %s (%s confidence)\n", f.Code, f.Title, strings.TrimPrefix(f.Confidence, "suspected_"))
		fmt.Fprintf(&out, "  %s\n", f.Cause)
		for _, e := range f.Evidence {
			fmt.Fprintf(&out, "  Evidence: %s\n", e)
		}
		fmt.Fprintf(&out, "  Recommendation: %s\n", f.Resolution)
	}
	fmt.Fprintf(&out, "\nSummary: %d passed, %d failed, %d warnings, %d skipped.\n", r.Summary.Passed, r.Summary.Failed, r.Summary.Warnings, r.Summary.Skipped)
	if !r.Complete {
		out.WriteString("Scan incomplete.\n")
	}
	_, err := io.WriteString(w, out.String())
	return err
}
