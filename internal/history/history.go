// Package history stores versioned observations and compares their diagnostic states.
package history

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	d "github.com/usensoz/deploydoctor/internal/diagnostics"
	"github.com/usensoz/deploydoctor/internal/logs"
	"github.com/usensoz/deploydoctor/internal/report"
)

type Sample struct {
	Schema       int              `json:"schema_version"`
	At           time.Time        `json:"at"`
	Elapsed      int64            `json:"elapsed_ms"`
	Indicators   []logs.Indicator `json:"log_indicators,omitempty"`
	Measurements map[string]any   `json:"measurements,omitempty"`
	Scope        string           `json:"configuration_fingerprint,omitempty"`
	Graph        string           `json:"graph_fingerprint,omitempty"`
	Report       report.Report    `json:"report"`
}
type Change struct {
	Key    string     `json:"key"`
	Before d.Severity `json:"before,omitempty"`
	After  d.Severity `json:"after,omitempty"`
	State  string     `json:"state"`
}

func New(r report.Report, started time.Time) Sample {
	return Sample{Schema: 2, At: time.Now().UTC(), Elapsed: time.Since(started).Milliseconds(), Report: r}
}
func (s Sample) Validate() error {
	if (s.Schema != 1 && s.Schema != 2) || s.At.IsZero() || s.Report.SchemaVersion != 1 || len(s.Report.Findings) > 4096 {
		return errors.New("invalid or unsupported snapshot")
	}
	return nil
}

// Multiple observations can share a code and target. Cancel equal severities
// before pairing differences, so adding one failure cannot imply a recovery.
func states(r report.Report) map[string]map[d.Severity]int {
	groups := map[string]map[d.Severity]int{}
	for _, f := range r.Findings {
		k := f.Code
		if f.Target != "" {
			k += " " + f.Target
		}
		if groups[k] == nil {
			groups[k] = map[d.Severity]int{}
		}
		groups[k][f.Severity]++
	}
	return groups
}
func Changes(a, b report.Report) []Change {
	left, right := states(a), states(b)
	keys := []string{}
	for k := range left {
		keys = append(keys, k)
	}
	for k := range right {
		if _, ok := left[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	out := []Change{}
	for _, k := range keys {
		var before, after []d.Severity
		for _, sev := range []d.Severity{d.Skip, d.Pass, d.Warn, d.Fail} {
			delta := left[k][sev] - right[k][sev]
			for range max(0, delta) {
				before = append(before, sev)
			}
			for range max(0, -delta) {
				after = append(after, sev)
			}
		}
		for j := 0; j < max(len(before), len(after)); j++ {
			var x, y d.Severity
			if j < len(before) {
				x = before[j]
			}
			if j < len(after) {
				y = after[j]
			}
			state := "changed"
			switch {
			case x == "":
				state = "added"
			case y == "":
				state = "removed"
			case x == d.Skip || y == d.Skip:
			case (x == d.Fail || x == d.Warn) && y == d.Pass:
				state = "recovered"
			case y == d.Fail || y == d.Warn && x == d.Pass:
				state = "regressed"
			}
			if !a.Complete || !b.Complete {
				state = "unverified"
			}
			out = append(out, Change{k, x, y, state})
		}
	}
	return out
}
func ResourceMiB(f d.Finding) (uint64, bool) {
	if len(f.Evidence) != 1 || f.Code != "SYS002" && f.Code != "SYS003" {
		return 0, false
	}
	raw, ok := strings.CutSuffix(f.Evidence[0], " MiB")
	v, e := strconv.ParseUint(raw, 10, 64)
	return v, ok && e == nil
}

type VersionChange struct {
	Runtime       string `json:"runtime"`
	Before, After []string
}
type Difference struct {
	Versions      []VersionChange  `json:"runtime_version_changes"`
	Findings      []Change         `json:"findings"`
	Configuration string           `json:"configuration"`
	Graph         string           `json:"graph"`
	Capacity      []CapacityChange `json:"capacity_changes"`
}
type CapacityChange struct {
	Metric              string
	BeforeMiB, AfterMiB uint64
}

func fingerprint(a, b string) string {
	if a == "" || b == "" {
		return "unknown"
	}
	if a == b {
		return "equal"
	}
	return "changed"
}
func Compare(a, b Sample, tolerance uint64) Difference {
	diff := Difference{Findings: Changes(a.Report, b.Report), Configuration: fingerprint(a.Scope, b.Scope), Graph: fingerprint(a.Graph, b.Graph), Capacity: []CapacityChange{}, Versions: []VersionChange{}}
	for _, label := range []string{"Node.js", "Python", "Go", "Java", ".NET SDK"} {
		before := observedVersions(a.Report, label)
		after := observedVersions(b.Report, label)
		if before != nil && after != nil && !slices.Equal(before, after) {
			diff.Versions = append(diff.Versions, VersionChange{label, before, after})
		}
	}
	if diff.Configuration == "changed" {
		for j := range diff.Findings {
			diff.Findings[j].State = "scope_changed"
		}
	}
	old := map[string]uint64{}
	for _, f := range a.Report.Findings {
		if v, ok := ResourceMiB(f); ok {
			old[f.Code] = v
		}
	}
	for _, f := range b.Report.Findings {
		v, ok := ResourceMiB(f)
		o, found := old[f.Code]
		if ok && found && v != o && max(o, v)-min(o, v) >= tolerance {
			diff.Capacity = append(diff.Capacity, CapacityChange{f.Code, o, v})
		}
	}
	return diff
}

var numericVersion = regexp.MustCompile(`^[0-9]{1,8}(\.[0-9]{1,8}){0,2}$`)

// v1 reports already contain sanitized numeric versions. Read both legacy and
// current snapshots without treating an absent observation as an uninstall.
func observedVersions(r report.Report, label string) []string {
	for _, f := range r.Findings {
		if f.Code != "RUN002" || !strings.HasPrefix(f.Title, label+" ") || len(f.Evidence) == 0 {
			continue
		}
		raw, ok := strings.CutPrefix(f.Evidence[0], "Reported version: ")
		if !ok {
			continue
		}
		raw, _, _ = strings.Cut(raw, ";")
		values := strings.Split(raw, ", ")
		if len(values) > 64 {
			return nil
		}
		for _, v := range values {
			if !numericVersion.MatchString(v) {
				return nil
			}
		}
		slices.Sort(values)
		return slices.Compact(values)
	}
	return nil
}
