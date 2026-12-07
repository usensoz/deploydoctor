//go:build !windows

package cli

func enableColor(_ uintptr) (bool, func()) { return true, func() {} }
