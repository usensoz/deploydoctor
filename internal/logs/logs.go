package logs

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"time"
)

const MaxBytes = 8 << 20

type Indicator struct {
	Code     string `json:"code"`
	Count    int    `json:"matching_lines"`
	FirstUTC string `json:"first_timestamp,omitempty"`
	LastUTC  string `json:"last_timestamp,omitempty"`
}

var patterns = []struct {
	id   string
	text []string
}{
	{"bind_conflict", []string{"eaddrinuse", "address already in use"}}, {"connection_refused", []string{"econnrefused", "connection refused"}},
	{"timeout", []string{"etimedout", "connection timed out"}}, {"disk_full", []string{"enospc", "no space left on device"}}, {"permission", []string{"eacces", "permission denied"}},
	{"oom", []string{"out of memory", "oomkilled"}}, {"db_auth", []string{"password authentication failed", "access denied for user"}},
	{"tls", []string{"tls handshake", "certificate verify failed"}}, {"dns", []string{"enotfound", "temporary failure in name resolution"}},
	{"dependency", []string{"module_not_found", "modulenotfounderror"}}, {"runtime", []string{"unsupported engine", "unsupportedclassversionerror"}},
	{"container_start", []string{"crashloopbackoff", "failed to start container"}},
}

func Analyze(ctx context.Context, input io.Reader) ([]Indicator, error) {
	r := &io.LimitedReader{R: input, N: MaxBytes + 1}
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), 64<<10)
	result := make([]Indicator, len(patterns))
	firstTimes := make([]time.Time, len(patterns))
	lastTimes := make([]time.Time, len(patterns))
	var folded []byte
	for s.Scan() {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		line := s.Bytes()
		folded = append(folded[:0], line...)
		for j, ch := range folded {
			if ch >= 'A' && ch <= 'Z' {
				folded[j] = ch + ('a' - 'A')
			}
		}
		var stamp time.Time
		parsed := false
		for n, p := range patterns {
			matched := false
			for _, token := range p.text {
				if bytes.Contains(folded, []byte(token)) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			i := &result[n]
			i.Code = p.id
			i.Count++
			if !parsed {
				parsed = true
				if len(line) >= 20 && line[4] == '-' {
					prefix, _, _ := bytes.Cut(line[:min(len(line), 64)], []byte(" "))
					stamp, _ = time.Parse(time.RFC3339Nano, string(prefix))
				}
			}
			if !stamp.IsZero() {
				if firstTimes[n].IsZero() {
					firstTimes[n] = stamp
				}
				lastTimes[n] = stamp
			}
		}
	}
	if s.Err() != nil || r.N <= 0 {
		return nil, errors.New("input or line exceeds limits, or read failed")
	}
	out := []Indicator{}
	for n, v := range result {
		if !firstTimes[n].IsZero() {
			v.FirstUTC = firstTimes[n].UTC().Format(time.RFC3339Nano)
			v.LastUTC = lastTimes[n].UTC().Format(time.RFC3339Nano)
		}
		if v.Count > 0 {
			out = append(out, v)
		}
	}
	return out, nil
}
