package security

import (
	"context"
	"crypto/sha1"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestSensitiveTrackedGitIndexes(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("Git is required to generate index fixtures")
	}
	for _, version := range []string{"2", "3", "4"} {
		t.Run(version, func(t *testing.T) {
			dir := t.TempDir()
			invoke := func(args ...string) {
				t.Helper()
				cmd := exec.Command(git, append([]string{"-C", dir}, args...)...)
				cmd.Env = append(os.Environ(), "GIT_CONFIG_SYSTEM="+os.DevNull, "GIT_CONFIG_GLOBAL="+os.DevNull)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("git fixture setup: %v, %s", err, out)
				}
			}
			invoke("init", "-q", "--object-format=sha1")
			invoke("config", "index.version", version)
			if err = os.Mkdir(filepath.Join(dir, "nested"), 0700); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{".env", ".env.example", "nested/.env.production", "nested/key.pem", "nested/normal.txt"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			invoke("add", "--", ".env", ".env.example", "nested")
			invoke("update-index", "--index-version", version)
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			if got, err := SensitiveTrackedPaths(context.Background(), root); err != nil || got != 3 {
				t.Fatalf("found %d files, error=%v", got, err)
			}
		})
	}
}
func FuzzGitIndex(f *testing.F) {
	f.Add([]byte("DIRC\x00\x00\x00\x04\x00\x00\x00\x00"))
	f.Add(append([]byte("DIRC\x00\x00\x00\x04\x00\x00\x00\x01"), make([]byte, 62)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < MaxFile {
			digest := sha1.Sum(data)
			_, _ = countSensitive(context.Background(), append(data, digest[:]...))
		}
	})
}
