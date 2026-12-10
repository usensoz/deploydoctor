// Command example-clock demonstrates a protocol v1 local observation.
package main

import (
	"encoding/json"
	"io"
	"os"
	"time"
)

func observe(r io.Reader, w io.Writer) bool {
	var req struct {
		Protocol  int
		Operation string
	}
	if json.NewDecoder(io.LimitReader(r, 4096)).Decode(&req) != nil || req.Protocol != 1 || req.Operation != "observe" {
		return false
	}
	sev := "pass"
	if time.Now().UTC().Year() < 2020 {
		sev = "warn"
	}
	return json.NewEncoder(w).Encode(map[string]any{"protocol": 1, "findings": []map[string]string{{"code": "CLOCK001", "severity": sev}}}) == nil
}
func main() {
	if !observe(os.Stdin, os.Stdout) {
		os.Exit(2)
	}
}
