package cli

import "golang.org/x/sys/windows"

func enableColor(fd uintptr) (bool, func()) {
	handle := windows.Handle(fd)
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return false, func() {}
	}
	enabled := mode | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	if enabled == mode {
		return true, func() {}
	}
	if err := windows.SetConsoleMode(handle, enabled); err != nil {
		return false, func() {}
	}
	return true, func() { _ = windows.SetConsoleMode(handle, mode) }
}
