package cli

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/usensoz/deploydoctor/internal/config"
	"github.com/usensoz/deploydoctor/internal/dashboard"
	"github.com/usensoz/deploydoctor/internal/discovery"
	"github.com/usensoz/deploydoctor/internal/history"
	"github.com/usensoz/deploydoctor/internal/report"
	"github.com/usensoz/deploydoctor/internal/rules"
)

type row = map[string]any

func dashboardCommand(ctx context.Context, o options, out, stderr io.Writer, v string) int {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	root, e := os.OpenRoot(o.path)
	if e != nil {
		return problem(stderr, "cannot open project")
	}
	defer root.Close()
	feed := new(dashboard.Feed)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var prev report.Report
		var timeline, resources []row
		for ctx.Err() == nil {
			r, status := o.sample(ctx, io.Discard, v)
			inv := discovery.Inspect(ctx, root)
			graph := discovery.Build(inv)
			if status != 0 {
				inv.Issues = append(inv.Issues, discovery.Issue{Source: "deploydoctor.yaml", Message: "scan unavailable"})
			}
			if _, err := config.Load(root); err != nil {
				inv.Issues = append(inv.Issues, discovery.Issue{Source: "deploydoctor.yaml", Message: err.Error()})
			}
			at := time.Now().UTC()
			changes := history.Changes(prev, r)
			prev = r
			timeline = append(timeline, row{"at": at, "count": len(changes), "changes": changes[:min(len(changes), 16)]})
			timeline = timeline[max(0, len(timeline)-60):]
			for _, f := range r.Findings {
				if n, ok := history.ResourceMiB(f); ok {
					resources = append(resources, row{"at": at, "metric": f.Title, "mib": n})
				}
			}
			resources = resources[max(0, len(resources)-120):]
			var replay, baselines []row
			if p, err := statePath(o); err == nil {
				if _, err = os.Stat(p); err == nil {
					if store, err := history.Open(p); err == nil {
						names, _ := store.List("baseline")
						for _, name := range names {
							if a, e := store.Baseline(name); e == nil {
								baselines = append(baselines, row{"name": name, "changes": history.Changes(a.Report, r)})
							}
						}
						ids, _ := store.List("incident")
						for _, id := range ids[:min(2, len(ids))] {
							store.Read(ctx, id, func(s history.Sample) error {
								replay = append(replay, row{"id": id, "at": s.At, "summary": s.Report.Summary, "complete": s.Report.Complete})
								if len(replay) > 60 {
									replay = replay[1:]
								}
								return nil
							})
						}
						store.Close()
					}
				}
			}
			if feed.Publish(row{"at": at, "report": r, "graph": graph, "discovery_complete": inv.Complete, "hypotheses": rules.Investigate(r.Findings, r.RootCauses), "timeline": timeline, "resources": resources, "issues": discovery.Audit(inv), "baselines": baselines, "replay": replay}) != nil {
				break
			}
			if !history.Delay(ctx, o.interval) {
				break
			}
		}
	}()
	err := dashboard.Serve(ctx, o.listen, feed, out)
	cancel()
	<-done
	if err != nil {
		return problem(stderr, "dashboard could not bind or serve the loopback address")
	}
	return 0
}
