package checks

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/usensoz/deploydoctor/internal/config"
	d "github.com/usensoz/deploydoctor/internal/diagnostics"
	"github.com/usensoz/deploydoctor/internal/platform"
)

type runtimeProbe struct {
	label   string
	name    string
	args    []string
	pattern *regexp.Regexp
}

var probes = map[string]runtimeProbe{
	"node":   {"Node.js", "node", []string{"--version"}, regexp.MustCompile(`(?m)^v([0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8})(?:[-+][^\s]+)?\s*$`)},
	"python": {"Python", "python3", []string{"-I", "-S", "--version"}, regexp.MustCompile(`(?m)^Python ([0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8})(?:[a-z][^\s]*)?\s*$`)},
	"java":   {"Java", "java", []string{"-version"}, regexp.MustCompile(`(?m)^(?:openjdk|java) version "([0-9]{1,8}(?:\.[0-9]{1,8}){0,2})(?:[^"]*)"`)},
	"go":     {"Go", "go", []string{"version"}, regexp.MustCompile(`(?m)^go version go([0-9]{1,8}\.[0-9]{1,8}(?:\.[0-9]{1,8})?)(?:[^\s]*)? [^\s]+\s*$`)},
	"dotnet": {".NET SDK", "dotnet", []string{"--list-sdks"}, regexp.MustCompile(`(?m)^([0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8})(?:[-+][^\s]+)? \[`)},
}

func (i Inputs) runtime(ctx context.Context, key, requirement string) []d.Finding {
	p := probes[key]
	output, err := i.Host.Command(ctx, p.name, p.args...)
	if key == "python" && errors.Is(err, platform.ErrUnavailable) {
		output, err = i.Host.Command(ctx, "python", p.args...)
	}
	if err != nil {
		sev := d.Skip
		message := "Version command did not complete successfully."
		if errors.Is(err, platform.ErrUnavailable) {
			message = "No matching executable in the trusted PATH."
		}
		if requirement != "" {
			sev = d.Fail
		}
		return one(d.New("RUN001", sev, p.label+" version unavailable", message, "The tool may be absent, inaccessible or incompatible.", "Verify the tool installation and PATH for this account."))
	}
	matches := p.pattern.FindAllStringSubmatch(output, 64)
	if len(matches) == 0 {
		sev := d.Warn
		if requirement != "" {
			sev = d.Fail
		}
		return one(d.New("RUN001", sev, p.label+" version could not be determined", "No supported version format appeared.", "The tool may have no installed SDK or use a different output format.", "Verify installed versions directly."))
	}
	versions := []string{}
	match := false
	for _, m := range matches {
		version := m[1]
		if key == "java" && strings.HasPrefix(version, "1.") {
			version = strings.TrimPrefix(version, "1.")
		}
		versions = append(versions, version)
		match = match || config.Matches(version, requirement)
	}
	evidence := "Reported version: " + strings.Join(versions, ", ")
	if !match {
		return one(related(d.New("RUN002", d.Fail, p.label+" version requirement not met", evidence+"; required "+requirement+".", "Installed versions do not satisfy the configured numeric constraints.", "Select an installed runtime or SDK that meets the project requirement."), "application", "runtime"))
	}
	return one(d.New("RUN002", d.Pass, p.label+" runtime", evidence, "", ""))
}
