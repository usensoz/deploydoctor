package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfigValidation(t *testing.T) {
	invalid := []string{
		"workers: 0", "workers: 1000", "timeout: 0s", "timeout: 8h", "timeout: 42", "extra: secretvalue", "workers: 2\nworkers: 3",
		"unknown: &payload [secretvalue]\nruntime: *payload", "---\nworkers: 3\n---\nworkers: 2", "enabled: [dns]", "enabled: [env]\ndisabled: [env]",
		"runtime: {node: '*'}", "ports: [{port: 65536, expect: free}]", "endpoints: [{url: 'https://user:secretvalue@host/'}]",
		"endpoints: [{url: 'https://host/?token=secretvalue'}]", "endpoints: [{url: 'https://host/#secretvalue'}]",
		"endpoints: [{url: 'file:///etc/passwd'}]", "dns: ['-help']", "tcp: [127.0.0.1:abc]", "tls: ['[fe80::1%scope]:443']",
		"required_env: [secretvalue=42]", "databases: [{kind: other, target_env: FOO}]",
		"smtp: [{address: mail.example:587, mode: starttls, password_env: BAR}]",
		strings.Repeat(" ", 260*1024),
	}
	for index, value := range invalid {
		if _, err := Parse([]byte(value)); err == nil || strings.Contains(err.Error(), "secretvalue") {
			t.Errorf("case %d invalid or leaked: %v", index, err)
		}
	}
	c, err := Parse([]byte("timeout: 5s\nworkers: 2\nruntime: {node: '>=20 <23'}\nports: [{port: 3000, expect: free}]\ntcp: ['[::1]:3000']"))
	if err != nil || c.Timeout != 5*time.Second || c.Workers != 2 || c.ScanTimeout != 30*time.Second || len(c.Ports) != 1 {
		t.Fatalf("valid configuration: %+v, %v", c, err)
	}
}
func TestExampleConfiguration(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "deploydoctor.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Parse(data); err != nil {
		t.Fatal(err)
	}
}
func TestVersions(t *testing.T) {
	for _, row := range []struct {
		version, requirement string
		want                 bool
	}{
		{"20.5.2", ">=20 <21", true}, {"21.0.0", ">=20 <21", false}, {"17", "=17.0.0", true},
		{"1.24.9", ">=1.25", false}, {"1.26", ">1.25 <=1.26", true},
	} {
		if got := Matches(row.version, row.requirement); got != row.want {
			t.Errorf("Matches(%s, %s) = %t", row.version, row.requirement, got)
		}
	}
}
func FuzzParse(f *testing.F) {
	f.Add([]byte("workers: 2"))
	f.Add([]byte("extra: [a,b,"))
	f.Add([]byte("foo: &a {other: *a}"))
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = Parse(data) })
}
