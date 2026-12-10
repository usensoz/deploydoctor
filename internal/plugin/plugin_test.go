package plugin

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestApprovedPlugin(t *testing.T) {
	dir := t.TempDir()
	exe := "example-clock"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", filepath.Join(dir, exe), "../../examples/plugin")
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatal(string(b), e)
	}
	p := filepath.Join(dir, "plugin.json")
	data, _ := json.Marshal(Manifest{1, "clock", exe, "local-observation"})
	if e := os.WriteFile(p, data, 0600); e != nil {
		t.Fatal(e)
	}
	r, e := Inspect(p)
	if e != nil {
		t.Fatal(e)
	}
	result, e := Run(t.Context(), r)
	if e != nil || len(result.Findings) != 1 || result.Findings[0].Code != "CLOCK001" {
		t.Fatal(result, e)
	}
	r.Digest = "changed"
	if _, e = Run(t.Context(), r); e == nil {
		t.Fatal("changed binary accepted")
	}
}
func TestManifestBoundaries(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "plugin.json")
	for _, m := range []Manifest{{0, "clock", "x", "local-observation"}, {1, "clock", "../outside", "local-observation"}, {1, "clock", "x", "network"}} {
		data, _ := json.Marshal(m)
		os.WriteFile(p, data, 0600)
		if _, e := Inspect(p); e == nil {
			t.Fatal(m)
		}
	}
}
