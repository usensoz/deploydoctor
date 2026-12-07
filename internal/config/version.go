package config

import (
	"regexp"
	"strconv"
	"strings"
)

var versionPattern = regexp.MustCompile(`^[0-9]{1,8}(\.[0-9]{1,8}){0,2}$`)

func ValidRequirement(raw string) bool {
	parts := strings.Fields(raw)
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		_, number := splitVersion(part)
		if !versionPattern.MatchString(number) {
			return false
		}
	}
	return true
}
func splitVersion(raw string) (string, string) {
	for _, operator := range []string{">=", "<=", ">", "<", "="} {
		if strings.HasPrefix(raw, operator) {
			return operator, raw[len(operator):]
		}
	}
	return "=", raw
}
func Matches(version, requirement string) bool {
	for _, part := range strings.Fields(requirement) {
		op, wanted := splitVersion(part)
		cmp := compare(version, wanted)
		if op == "=" && cmp != 0 || op == ">=" && cmp < 0 || op == "<=" && cmp > 0 || op == ">" && cmp <= 0 || op == "<" && cmp >= 0 {
			return false
		}
	}
	return true
}
func compare(left, right string) int {
	a, b := strings.Split(left, "."), strings.Split(right, ".")
	for i := 0; i < 3; i++ {
		var x, y int
		if i < len(a) {
			x, _ = strconv.Atoi(a[i])
		}
		if i < len(b) {
			y, _ = strconv.Atoi(b[i])
		}
		if x != y {
			return x - y
		}
	}
	return 0
}
