package cli

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/usensoz/deploydoctor/internal/config"
	"github.com/usensoz/deploydoctor/internal/discovery"
	"github.com/usensoz/deploydoctor/internal/history"
	"github.com/usensoz/deploydoctor/internal/logs"
	"github.com/usensoz/deploydoctor/internal/report"
	"github.com/usensoz/deploydoctor/internal/security"
)

func statePath(o options) (string, error) {
	if o.store != "" {
		return filepath.Abs(o.store)
	}
	cwd, e := filepath.Abs(o.path)
	if e != nil {
		return "", e
	}
	cwd, e = filepath.EvalSymlinks(cwd)
	if e != nil {
		return "", e
	}
	base, e := os.UserConfigDir()
	if e != nil {
		return "", e
	}
	return filepath.Join(base, "deploydoctor", "history", fmt.Sprintf("%x", sha256.Sum256([]byte(cwd)))[:24]), nil
}
func openStore(o options) (*history.Store, error) {
	p, e := statePath(o)
	if e != nil {
		return nil, e
	}
	return history.Open(p)
}
func historyCommand(ctx context.Context, cmd, sub string, args []string, o options, out, stderr io.Writer, v string) int {
	if cmd == "diff" {
		if len(args) != 2 {
			return problem(stderr, "diff needs two JSON reports")
		}
		a, e := readReport(args[0])
		if e != nil {
			return problem(stderr, "invalid first report")
		}
		b, e := readReport(args[1])
		if e != nil {
			return problem(stderr, "invalid second report")
		}
		return emit(out, history.Changes(a, b))
	}
	if cmd == "watch" {
		if len(args) != 0 {
			return problem(stderr, "unexpected watch arguments")
		}
		return sampleLoop(ctx, o, out, stderr, v, nil)
	}
	store, e := openStore(o)
	if e != nil {
		return problem(stderr, "cannot open private state directory")
	}
	defer store.Close()
	if sub == "list" && len(args) == 0 {
		a, e := store.List(cmd)
		if e != nil {
			return 3
		}
		return emit(out, a)
	}
	if cmd == "incident" {
		if sub == "record" && len(args) == 0 {
			if err := store.Expire(o.retention); err != nil {
				return 3
			}
			writer, e := store.StartLimited(o.sessions, o.quota)
			if e != nil {
				return problem(stderr, "cannot allocate incident session")
			}
			if _, e = fmt.Fprintln(out, writer.ID); e != nil {
				writer.Close()
				return 3
			}
			result := sampleLoop(ctx, o, out, stderr, v, writer)
			if writer.Close() != nil {
				return 3
			}
			return result
		}
		if len(args) != 1 {
			return problem(stderr, "incident identifier required")
		}
		id := args[0]
		switch sub {
		case "stop":
			e = store.Stop(id)
		case "delete":
			e = store.Delete(id)
		case "replay", "show", "export":
			count := 0
			var previous report.Report
			closed, e := store.Read(ctx, id, func(s history.Sample) error {
				count++
				switch sub {
				case "export":
					return json.NewEncoder(out).Encode(s)
				case "replay":
					changes := history.Changes(previous, s.Report)
					previous = s.Report
					return json.NewEncoder(out).Encode(map[string]any{"source": "historical", "at": s.At, "changes": changes, "summary": s.Report.Summary})
				}
				return nil
			})
			if e != nil {
				return problem(stderr, "incident could not be read")
			}
			if sub == "show" {
				if emit(out, map[string]any{"source": "historical", "samples": count, "closed": closed}) != 0 {
					return 3
				}
			}
			if !closed {
				return 3
			}
			return 0
		default:
			return problem(stderr, "unknown incident command")
		}
	} else {
		name := o.name
		if len(args) > 0 {
			name = args[0]
		}
		if len(args) > 1 && !(len(args) == 2 && sub == "compare") {
			return problem(stderr, "unexpected baseline arguments")
		}
		switch sub {
		case "create":
			r, code := o.sample(ctx, stderr, v)
			if code != 0 {
				return code
			}
			if !r.Complete {
				return 3
			}
			e = store.Save(name, capture(ctx, o, r, time.Now(), true))
		case "delete":
			if len(args) != 1 {
				return problem(stderr, "baseline delete requires an explicit name")
			}
			e = store.RemoveBaseline(name)
		case "show", "compare":
			a, err := store.Baseline(name)
			if err != nil {
				return problem(stderr, "baseline unavailable")
			}
			if sub == "show" {
				return emit(out, a)
			}
			var b history.Sample
			if len(args) == 2 {
				s, err := store.Baseline(args[1])
				if err != nil {
					return problem(stderr, "second baseline unavailable")
				}
				b = s
			} else {
				var code int
				r, code := o.sample(ctx, stderr, v)
				b = capture(ctx, o, r, time.Now(), true)
				if code != 0 {
					return code
				}
			}
			if emit(out, history.Compare(a, b, o.tolerance)) != 0 || !b.Report.Complete {
				return 3
			}
			return 0
		default:
			return problem(stderr, "unknown baseline command")
		}
	}
	if e != nil {
		return problem(stderr, "record unavailable, already exists or quota reached")
	}
	return 0
}
func readReport(name string) (report.Report, error) {
	var r report.Report
	root, e := os.OpenRoot(filepath.Dir(name))
	if e != nil {
		return r, e
	}
	defer root.Close()
	b, e := security.Read(root, filepath.Base(name))
	if e != nil {
		return r, e
	}
	if json.Unmarshal(b, &r) != nil || r.SchemaVersion != 1 || r.Findings == nil {
		return r, history.ErrInvalid
	}
	return r, nil
}
func sampleLoop(ctx context.Context, o options, out, stderr io.Writer, v string, w *history.Writer) int {
	start := time.Now()
	var prev report.Report
	if w != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.duration)
		defer cancel()
		done := make(chan struct{})
		defer func() { cancel(); <-done }()
		go func() {
			defer close(done)
			for history.Delay(ctx, 250*time.Millisecond) {
				if w.Stopped() {
					cancel()
					return
				}
			}
		}()
	}
	for n := 0; ctx.Err() == nil && (o.samples == 0 || n < o.samples); n++ {
		if w != nil && w.Stopped() {
			break
		}
		r, code := o.sample(ctx, stderr, v)
		if code != 0 {
			return code
		}
		s := history.New(r, start)
		if w != nil {
			s = capture(ctx, o, r, start, false)
			if o.log != "" {
				f, e := openInput(o.log)
				if e != nil {
					return problem(stderr, "authorized incident log unavailable")
				}
				s.Indicators, e = logs.Analyze(ctx, f)
				f.Close()
				if e != nil {
					return problem(stderr, "authorized log exceeded limits or sampling was canceled")
				}
			}
			if e := w.Append(s); e != nil {
				return 3
			}
		} else {
			changes := history.Changes(prev, r)
			if len(changes) > 0 || n == 0 || prev.Complete != r.Complete {
				if o.json {
					if e := json.NewEncoder(out).Encode(map[string]any{"at": s.At, "complete": r.Complete, "changes": changes, "summary": r.Summary}); e != nil {
						return 3
					}
				} else {
					if _, e := fmt.Fprintf(out, "%s · %d passed, %d failed, %d warnings, %d skipped (complete %t)\n", s.At.Format(time.RFC3339), r.Summary.Passed, r.Summary.Failed, r.Summary.Warnings, r.Summary.Skipped, r.Complete); e != nil {
						return 3
					}
					for _, c := range changes {
						if _, e := fmt.Fprintf(out, "  %s · %s → %s (%s)\n", c.Key, c.Before, c.After, c.State); e != nil {
							return 3
						}
					}
				}
			}
		}
		prev = r
		if o.samples > 0 && n+1 >= o.samples {
			break
		}
		if !history.Delay(ctx, o.interval) {
			break
		}
	}
	return 0
}

func capture(ctx context.Context, o options, r report.Report, start time.Time, graph bool) history.Sample {
	s := history.New(r, start)
	s.Measurements = measurements(ctx, o.path)
	root, err := os.OpenRoot(o.path)
	if err != nil {
		return s
	}
	defer root.Close()
	if conf, err := config.Load(root); err == nil {
		b, _ := json.Marshal([]any{conf, o.only, o.network})
		s.Scope = fmt.Sprintf("%x", sha256.Sum256(b))
	}
	if graph {
		inv := discovery.Inspect(ctx, root)
		if inv.Complete {
			b, _ := json.Marshal(discovery.Build(inv))
			s.Graph = fmt.Sprintf("%x", sha256.Sum256(b))
		}
	}
	return s
}
