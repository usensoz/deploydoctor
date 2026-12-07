//go:build linux || darwin

package checks

import (
	"errors"
	"syscall"
)

func addressInUse(err error) bool      { return errors.Is(err, syscall.EADDRINUSE) }
func connectionRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }
func unsupportedFamily(err error) bool {
	return errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL)
}
