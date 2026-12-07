package cli

import (
	"io"
	"os"

	"golang.org/x/term"
)

func terminalColor(stdout io.Writer, disabled bool) (bool, func()) {
	if !disabled && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" {
		if f, ok := stdout.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			return enableColor(f.Fd())
		}
	}
	return false, func() {}
}
