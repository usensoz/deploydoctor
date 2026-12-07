package security

import (
	"errors"
	"io"
	"io/fs"
	"os"
)

const MaxFile = 256 * 1024

// Read uses a filesystem root to prevent escape and rejects special files.
func Read(root *os.Root, name string) ([]byte, error) {
	file, err := open(root, name, MaxFile)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, MaxFile+1))
	if len(content) > MaxFile {
		return nil, errors.New("file exceeds size limit")
	}
	return content, err
}
func Missing(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// Open safely opens a regular project file for a bounded caller-side read.
func Open(root *os.Root, name string) (*os.File, error) { return open(root, name, -1) }

func open(root *os.Root, name string, maxSize int64) (*os.File, error) {
	entry, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !entry.Mode().IsRegular() || (maxSize >= 0 && entry.Size() > maxSize) {
		return nil, errors.New("expected a regular file within size limits")
	}
	file, err := openRegular(root, name)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(entry, opened) {
		file.Close()
		return nil, errors.New("file changed during inspection")
	}
	return file, nil
}
