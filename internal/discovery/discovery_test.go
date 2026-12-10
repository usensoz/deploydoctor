package discovery

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/usensoz/deploydoctor/internal/config"
)

func fixture(tb testing.TB) *os.Root {
	tb.Helper()
	r, e := os.OpenRoot("testdata/shop")
	if e != nil {
		tb.Fatal(e)
	}
	tb.Cleanup(func() { r.Close() })
	return r
}
func TestInventoryGraph(t *testing.T) {
	r := fixture(t)
	a := Inspect(t.Context(), r)
	if !a.Complete {
		t.Fatal(a.Issues)
	}
	if !reflect.DeepEqual(a, Inspect(t.Context(), r)) {
		t.Fatal("unstable inventory")
	}
	b, _ := json.Marshal(a)
	if strings.Contains(string(b), "private-fixture") || strings.Contains(string(b), "must never execute") {
		t.Fatal("manifest values leaked")
	}
	g := Build(a)
	if g.Cyclic || len(g.Order) != len(g.Nodes) || !slices.Contains(g.Affected("compose.yaml:cache"), "compose.yaml:api") {
		t.Fatal(g)
	}
	if a.Suggested(config.Defaults()).Runtime["node"] != "" {
		t.Fatal("child requirement applied to root")
	}
	for _, format := range []string{"dot", "mermaid"} {
		var b strings.Builder
		if g.Render(&b, format) != nil || !strings.Contains(b.String(), "compose.yaml:cache") {
			t.Fatal(format)
		}
	}
}
func TestBoundsAndPrecedence(t *testing.T) {
	dir := t.TempDir()
	r, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	if e = r.WriteFile("go.mod", []byte("module foo\ngo 1.26.0\n"), 0600); e != nil {
		t.Fatal(e)
	}
	c := config.Defaults()
	c.Runtime = map[string]string{"go": "1.27.0"}
	a := Inspect(t.Context(), r)
	if a.Suggested(c).Runtime["go"] != "1.27.0" || a.Suggested(config.Defaults()).Runtime["go"] != ">=1.26.0" {
		t.Fatal(a)
	}
	r.WriteFile("package.json", make([]byte, 300000), 0600)
	if Inspect(t.Context(), r).Complete {
		t.Fatal("oversize accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if Inspect(ctx, r).Complete {
		t.Fatal("cancel ignored")
	}
	if os.Symlink(t.TempDir(), filepath.Join(dir, "outside")) == nil {
		if f := Inspect(t.Context(), r); len(f.Facts) != len(a.Facts) {
			t.Fatal("followed link")
		}
	}
}
func TestGraphCycleAndUnresolved(t *testing.T) {
	var i Inventory
	i.compose("compose.yml", []byte("services:\n  a: {depends_on: [b]}\n  b: {depends_on: [a, missing]}\n"))
	g := Build(i)
	if !g.Cyclic || g.Order != nil {
		t.Fatal(g)
	}
	if !slices.ContainsFunc(g.Nodes, func(n Node) bool { return n.ID == "compose.yml:missing" && n.Status == "unresolved" }) {
		t.Fatal(g.Nodes)
	}
}
func BenchmarkDiscovery(b *testing.B) {
	r := fixture(b)
	b.ReportAllocs()
	for b.Loop() {
		Inspect(b.Context(), r)
	}
}
func BenchmarkGraph(b *testing.B) {
	a := Inspect(b.Context(), fixture(b))
	b.ReportAllocs()
	for b.Loop() {
		Build(a)
	}
}
func FuzzManifest(f *testing.F) {
	f.Add([]byte("{}"))
	f.Add([]byte("services: {a: {}}"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 8192 {
			return
		}
		i := Inventory{}
		i.compose("compose.yaml", b)
		i.parse("package.json", "package.json", b)
		Build(i)
	})
}
