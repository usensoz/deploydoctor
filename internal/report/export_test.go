package report

import (
	"io"
	"strings"
	"testing"
	"time"

	d "github.com/usensoz/deploydoctor/internal/diagnostics"
)

func TestEscape(t *testing.T) {
	r := New("test", []d.Finding{d.New("ENV003", d.Warn, "<script>alert(1)</script>", "[link](file://x)", "", "")}, nil, true)
	for _, format := range []string{"html", "markdown"} {
		var b strings.Builder
		if Export(&b, r, format, time.Now()) != nil || strings.Contains(b.String(), "<script>") {
			t.Fatal(format, b.String())
		}
	}
}
func BenchmarkReport(b *testing.B) {
	r := New("test", []d.Finding{d.New("NET001", d.Fail, "Port", "Address in use.", "", "Inspect owner.")}, nil, true)
	b.ReportAllocs()
	at := time.Now()
	for b.Loop() {
		Export(io.Discard, r, "html", at)
	}
}
