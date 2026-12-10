package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIncidentBaselineAndReplay(t *testing.T) {
	project := t.TempDir()
	store := filepath.Join(t.TempDir(), "state")
	common := []string{"--path", project, "--only", "env", "--store", store}
	run := func(prefix []string, args ...string) (int, string) {
		t.Helper()
		cmd := append(append(append([]string{}, prefix...), common...), args...)
		code, out, err := invoke(cmd...)
		if code != 0 {
			t.Log(cmd, code, err)
		}
		return code, out
	}
	if code, _ := run([]string{"baseline", "create"}, "before"); code != 0 {
		t.Fatal(code)
	}
	os.WriteFile(filepath.Join(project, ".env.example"), []byte("DB_PASSWORD=private-do-not-emit\n"), 0600)
	if code, out := run([]string{"baseline", "compare"}, "before"); code != 0 || !strings.Contains(out, "ENV001") || strings.Contains(out, "private-do-not-emit") {
		t.Fatal(code, out)
	}
	code, id := run([]string{"incident", "record"}, "--samples", "1")
	if code != 0 {
		t.Fatal(code)
	}
	id = strings.TrimSpace(id)
	if e := os.RemoveAll(project); e != nil {
		t.Fatal(e)
	}
	code, out := run([]string{"incident", "replay"}, id)
	if code != 0 || !strings.Contains(out, "historical") || strings.Contains(out, "private-do-not-emit") {
		t.Fatal(code, out)
	}
	if code, _ := run([]string{"incident", "delete"}, id); code != 0 {
		t.Fatal(code)
	}
}
func TestStaticAndCI(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("services:\n  web: {privileged: true, depends_on: [absent]}\n"), 0600)
	for _, sub := range []string{"config", "security"} {
		code, out, _ := invoke("audit", sub, "--path", dir)
		if code != 1 || !strings.Contains(out, "compose.yaml") {
			t.Fatal(code, out)
		}
	}
	os.WriteFile(filepath.Join(dir, ".env"), []byte("X=1\nX=2\n"), 0600)
	code, out, _ := invoke("ci", "--path", dir, "--only", "env", "--fail-on", "warning", "--format", "sarif")
	if code != 1 || !strings.Contains(out, "2.1.0") || !json.Valid([]byte(out)) {
		t.Fatal(code, out)
	}
	code, _, _ = invoke("ci", "--path", dir, "--only", "env")
	if code != 0 {
		t.Fatal(code)
	}
}
func TestGraphGolden(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module golden\ngo 1.26.0\n"), 0600)
	code, out, _ := invoke("graph", "--format", "dot", "--path", dir)
	want := "digraph deployment {\n  n0 [label=\"project:.\"];\n  n1 [label=\"project:./runtime:go\"];\n  n0 -> n1;\n}\n"
	if code != 0 || out != want {
		t.Fatal(code, out)
	}
}
