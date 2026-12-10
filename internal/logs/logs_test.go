package logs

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPrivacyAndLimits(t *testing.T) {
	result, e := Analyze(t.Context(), strings.NewReader("2026-01-01T05:00:00+05:00 EACCES password=secret\nEACCES EACCES\n"))
	b, _ := json.Marshal(result)
	if e != nil || len(result) != 1 || result[0].Count != 2 || result[0].FirstUTC != "2026-01-01T00:00:00Z" || strings.Contains(string(b), "secret") {
		t.Fatal(result, e)
	}
	if _, e = Analyze(t.Context(), strings.NewReader(strings.Repeat("a", 65537))); e == nil {
		t.Fatal("oversize line")
	}
}
func BenchmarkAnalyze(b *testing.B) {
	data := strings.Repeat("2026-01-01T01:00:00Z EADDRINUSE private data\n", 256)
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		Analyze(b.Context(), strings.NewReader(data))
	}
}
