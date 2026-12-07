package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/usensoz/deploydoctor/internal/report"
)

func invoke(args ...string) (int, string, string) {
	var out, err bytes.Buffer
	code := Run(context.Background(), args, &out, &err, "0.1.0")
	return code, out.String(), err.String()
}
func TestScanRealLoopback(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.Error(w, "secret-response-body", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	target := strings.TrimPrefix(server.URL, "http://")
	_, port, _ := net.SplitHostPort(target)
	dir := t.TempDir()
	cfg := fmt.Sprintf("enabled: [network]\nports: [{port: %s, expect: free}]\nendpoints: [{url: %s/health}]\n", port, server.URL)
	if err := os.WriteFile(filepath.Join(dir, "deploydoctor.yaml"), []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	status, output, stderr := invoke("scan", "--path", dir, "--json")
	if status != 1 || stderr != "" || strings.Contains(output, "NET005") {
		t.Fatal(status, output, stderr)
	}
	status, output, stderr = invoke("scan", "--path", dir, "--json", "--allow-network")
	var parsed report.Report
	if err := json.Unmarshal([]byte(output), &parsed); err != nil {
		t.Fatal(err)
	}
	if status != 1 || stderr != "" || parsed.SchemaVersion != 1 || parsed.Summary.Failed != 2 || len(parsed.RootCauses) != 1 ||
		parsed.RootCauses[0].Code != "ROOT001" || strings.Contains(output, "secret-response-body") {
		t.Fatal(status, output, stderr)
	}
	// Closing waits for server request goroutines before reading the counter.
	server.Close()
	if calls != 1 {
		t.Fatalf("authorized exactly one HTTP request, observed %d", calls)
	}
}
func TestCLIValidation(t *testing.T) {
	for _, args := range [][]string{
		{"port", "-1"}, {"port", "70000"}, {"dns", "a/b"}, {"tls", "&invalid"}, {"scan", "--only", "notreal"}, {"scan", "--timeout", "0s"},
		{"--secret-flag=do-not-echo"}, {"port", "--bogus=do-not-echo", "12"}, {"explain", "do-not-echo"},
	} {
		if code, _, stderr := invoke(args...); code != 2 || strings.Contains(stderr, "do-not-echo") {
			t.Errorf("validation: %d, %q", code, stderr)
		}
	}
	if code, out, _ := invoke("explain", "NET001"); code != 0 || !strings.Contains(out, "occupied") && !strings.Contains(out, "in use") {
		t.Fatal(code, out)
	}
	if code, out, _ := invoke("version"); code != 0 || out != "DeployDoctor v0.1.0\n" {
		t.Fatal(code, out)
	}
	if code, out, _ := invoke("scan", "--path", t.TempDir(), "--only", "database"); code != 0 || !strings.Contains(out, "CFG002") {
		t.Fatal(code, out)
	}
}
func BenchmarkLocalScan(b *testing.B) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer server.Close()
	address := strings.TrimPrefix(server.URL, "http://")
	_, port, _ := net.SplitHostPort(address)
	path := b.TempDir()
	cfg := fmt.Sprintf("enabled: [system,network,env]\nports: [{port: %s, expect: listening}]\ntcp: [%s]\nendpoints: [{url: %s/health}]\nrequired_env: [APP_PORT]\n", port, address, server.URL)
	if err := os.WriteFile(filepath.Join(path, "deploydoctor.yaml"), []byte(cfg), 0600); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, ".env"), []byte("APP_PORT="+port+"\n"), 0600); err != nil {
		b.Fatal(err)
	}
	args := []string{"scan", "--path", path, "--json", "--allow-network"}
	b.ReportAllocs()
	for b.Loop() {
		if status := Run(context.Background(), args, io.Discard, io.Discard, "0.1.0"); status != 0 {
			b.Fatalf("scan exit status %d", status)
		}
	}
}
