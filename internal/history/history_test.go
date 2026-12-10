package history

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	d "github.com/usensoz/deploydoctor/internal/diagnostics"
	"github.com/usensoz/deploydoctor/internal/report"
)

func testSample() Sample {
	return New(report.New("test", []d.Finding{d.New("SYS002", d.Pass, "Memory", "512 MiB", "", "")}, nil, true), time.Now())
}
func storage(t testing.TB) *Store {
	t.Helper()
	p := filepath.Join(t.TempDir(), "private")
	s, e := Open(p)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	return s
}
func TestStoreBoundaries(t *testing.T) {
	s := storage(t)
	a := testSample()
	if s.Save("good", a) != nil || s.Save("good", a) == nil || s.Save("../unsafe", a) == nil {
		t.Fatal("exclusive creation or name validation failed")
	}
	v, e := s.Baseline("good")
	if e != nil || v.Schema != 2 {
		t.Fatal(v, e)
	}
	if s.RemoveBaseline("good") != nil {
		t.Fatal("remove")
	}
	w, e := s.StartLimited(1, 1)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.StartLimited(1, 1); e == nil {
		t.Fatal("quota")
	}
	if e = w.Append(a); e != nil {
		t.Fatal(e)
	}
	if s.Delete(w.ID) == nil {
		t.Fatal("active session deleted")
	}
	if e = s.Stop(w.ID); e != nil || !w.Stopped() {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	count := 0
	closed, e := s.Read(t.Context(), w.ID, func(Sample) error { count++; return nil })
	if !closed || e != nil || count != 1 {
		t.Fatal(count, closed, e)
	}
	if s.Delete(w.ID) != nil {
		t.Fatal("delete")
	}
	if _, e = s.Baseline("../../x"); e == nil {
		t.Fatal("traversal")
	}
}
func TestTruncatedRecovery(t *testing.T) {
	a := testSample()
	line, _ := json.Marshal(a)
	n := 0
	closed, e := readSegment(t.Context(), strings.NewReader(string(line)+"\n{\"at\":"), func(Sample) error { n++; return nil })
	if closed || e != nil || n != 1 {
		t.Fatal(n, e)
	}
	closed, e = readSegment(t.Context(), strings.NewReader("{}\n"), func(Sample) error { return nil })
	if closed || e == nil {
		t.Fatal("invalid complete record accepted")
	}
}
func TestToleranceAndSchema(t *testing.T) {
	a, b := testSample(), testSample()
	b.Report.Findings[0].Evidence = []string{"510 MiB"}
	if len(Compare(a, b, 10).Capacity) != 0 || len(Compare(a, b, 1).Capacity) != 1 {
		t.Fatal("capacity tolerance")
	}
	a.Schema = 1
	if a.Validate() != nil {
		t.Fatal("old snapshot")
	}
	a.Schema = 9
	if a.Validate() == nil {
		t.Fatal("unknown schema")
	}
}
func BenchmarkRecord(b *testing.B) {
	s := storage(b)
	a := testSample()
	b.ReportAllocs()
	for b.Loop() {
		w, e := s.Start()
		if e != nil {
			b.Fatal(e)
		}
		if w.Append(a) != nil || w.Close() != nil || s.Delete(w.ID) != nil {
			b.Fatal("record lifecycle")
		}
	}
}
func BenchmarkReplay(b *testing.B) {
	s := storage(b)
	w, _ := s.Start()
	for range 16 {
		if e := w.Append(testSample()); e != nil {
			b.Fatal(e)
		}
	}
	w.Close()
	b.ReportAllocs()
	for b.Loop() {
		_, e := s.Read(context.Background(), w.ID, func(Sample) error { return nil })
		if e != nil {
			b.Fatal(e)
		}
	}
}
func TestAggregatesDoNotInventTransitions(t *testing.T) {
	a := testSample().Report
	b := a
	b.Findings = append([]d.Finding{}, a.Findings...)
	b.Findings = append(b.Findings, d.New("SYS002", d.Fail, "", "", "", ""))
	changes := Changes(a, b)
	if len(changes) != 1 || changes[0].State != "added" || changes[0].After != d.Fail {
		t.Fatal(changes)
	}
}
func TestCrashedWriterRecovery(t *testing.T) {
	s := storage(t)
	w, e := s.Start()
	if e != nil {
		t.Fatal(e)
	}
	if e = w.Append(testSample()); e != nil {
		t.Fatal(e)
	}
	w.file.WriteString("{")
	w.file.Close()
	w.lease.Close()
	count := 0
	closed, e := s.Read(t.Context(), w.ID, func(Sample) error { count++; return nil })
	if closed || e != nil || count != 1 {
		t.Fatal(closed, count, e)
	}
	if s.Delete(w.ID) != nil {
		t.Fatal("stale session could not be removed")
	}
}

func TestObservedRuntimeChange(t *testing.T) {
	a, b := testSample(), testSample()
	a.Report.Findings = []d.Finding{d.New("RUN002", d.Pass, "Go runtime", "Reported version: 1.26.0", "", "")}
	b.Report.Findings = []d.Finding{d.New("RUN002", d.Pass, "Go runtime", "Reported version: 1.27.5", "", "")}
	diff := Compare(a, b, 256)
	if len(diff.Findings) != 0 || len(diff.Versions) != 1 || diff.Versions[0].After[0] != "1.27.5" {
		t.Fatal(diff)
	}
	b.Report.Findings = nil
	if len(Compare(a, b, 256).Versions) != 0 {
		t.Fatal("missing version treated as an uninstall")
	}
}
