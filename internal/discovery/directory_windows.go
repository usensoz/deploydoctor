//go:build windows

package discovery

import (
	"errors"
	"os"
)

func openDirectory(root *os.Root, name string) (*os.File, error) {
	entry, e := root.Lstat(name)
	if e != nil || !entry.IsDir() {
		return nil, errors.New("directory unavailable")
	}
	h, e := root.Open(name)
	if e != nil {
		return nil, e
	}
	s, e := h.Stat()
	if e != nil || !os.SameFile(entry, s) {
		h.Close()
		return nil, errors.New("directory changed during discovery")
	}
	return h, nil
}
