package rules

import (
	"reflect"
	"testing"

	d "github.com/usensoz/deploydoctor/internal/diagnostics"
)

func TestCorrelation(t *testing.T) {
	evidence := []d.Finding{
		{Code: "NET001", Severity: d.Fail, Group: "3000", Kind: "port-conflict", Evidence: []string{"occupied"}},
		{Code: "NET005", Severity: d.Fail, Group: "3000", Kind: "local-http", Evidence: []string{"HTTP refused"}},
		{Code: "SYS005", Severity: d.Fail, Kind: "process", Evidence: []string{"not visible"}},
		{Code: "DB003", Severity: d.Fail, Kind: "database", Target: "database[1]", Evidence: []string{"database refused"}},
	}
	got := Correlate(evidence)
	if len(got) != 2 || got[0].Code != "ROOT001" || got[0].Confidence != "suspected_medium" ||
		got[1].Code != "ROOT002" || got[1].Confidence != "suspected_low" || len(got[1].Evidence) != 3 {
		t.Fatalf("invalid correlation: %+v", got)
	}
	if !reflect.DeepEqual(got, Correlate(evidence)) {
		t.Fatal("non-deterministic correlation")
	}
	if got := Correlate(evidence[1:]); len(got) != 1 || got[0].Code != "ROOT002" {
		t.Fatalf("database correlation: %+v", got)
	}
	evidence[1].Group = "8080"
	if got := Correlate(evidence[:2]); len(got) != 0 {
		t.Fatalf("matched unrelated ports: %+v", got)
	}
	evidence[2].Severity = d.Skip
	if got := Correlate(evidence); len(got) != 0 {
		t.Fatalf("correlated an unobserved process result: %+v", got)
	}
}

func BenchmarkInvestigation(b *testing.B) {
	findings := []d.Finding{d.New("NET001", d.Fail, "Port", "Occupied", "", ""), d.New("SYS002", d.Warn, "Memory", "64 MiB", "", "")}
	b.ReportAllocs()
	for b.Loop() {
		Investigate(findings, Correlate(findings))
	}
}
