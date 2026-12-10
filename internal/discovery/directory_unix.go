//go:build linux || darwin

package discovery

import (
	"os"

	"golang.org/x/sys/unix"
)

func openDirectory(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
}
