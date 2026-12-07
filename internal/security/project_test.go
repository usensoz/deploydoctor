package security

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestReadProjectBoundary(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "valid"), []byte("inside"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "large"), make([]byte, MaxFile+1), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if content, err := Read(root, "valid"); err != nil || string(content) != "inside" {
		t.Fatalf("read returned %q, %v", content, err)
	}
	for _, path := range []string{outside, "../outside", ".", "large"} {
		if _, err := Read(root, path); err == nil {
			t.Errorf("unexpectedly read %s", path)
		}
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("Windows runner does not permit symlink creation")
		}
		t.Fatal(err)
	}
	if _, err := Read(root, "link"); err == nil {
		t.Fatal("followed a symlink")
	}
}
