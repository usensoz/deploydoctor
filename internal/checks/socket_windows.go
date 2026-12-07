package checks

import (
	"errors"
	"golang.org/x/sys/windows"
)

func addressInUse(err error) bool      { return errors.Is(err, windows.WSAEADDRINUSE) }
func connectionRefused(err error) bool { return errors.Is(err, windows.WSAECONNREFUSED) }
func unsupportedFamily(err error) bool {
	return errors.Is(err, windows.WSAEAFNOSUPPORT) || errors.Is(err, windows.WSAEPROTONOSUPPORT) || errors.Is(err, windows.WSAEADDRNOTAVAIL)
}
