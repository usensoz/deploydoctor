package main

import (
	"strings"
	"testing"
)

func TestProtocol(t *testing.T) {
	for _, c := range []struct {
		s  string
		ok bool
	}{{`{"protocol":1,"operation":"observe"}`, true}, {`{"protocol":7}`, false}, {"invalid", false}} {
		var w strings.Builder
		if observe(strings.NewReader(c.s), &w) != c.ok || c.ok && !strings.Contains(w.String(), "CLOCK001") {
			t.Fatal(c, w.String())
		}
	}
}
