package cli

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"

	"github.com/usensoz/deploydoctor/internal/bundle"
	"github.com/usensoz/deploydoctor/internal/discovery"
	"github.com/usensoz/deploydoctor/internal/history"
	"github.com/usensoz/deploydoctor/internal/report"
	"github.com/usensoz/deploydoctor/internal/rules"
)

func attachments(ctx context.Context, o options, r report.Report) (map[string]bundle.Attachment, error) {
	out := map[string]bundle.Attachment{}
	if o.include == "" {
		return out, nil
	}
	var inv discovery.Inventory
	wants := strings.Split(o.include, ",")
	if slices.Contains(wants, "graph") || slices.Contains(wants, "metadata") {
		root, e := os.OpenRoot(o.path)
		if e != nil {
			return nil, e
		}
		inv = discovery.Inspect(ctx, root)
		root.Close()
	}
	for _, key := range wants {
		name := key + ".json"
		if _, ok := out[name]; ok {
			return nil, errors.New("duplicate selection")
		}
		a := bundle.Attachment{}
		switch key {
		case "graph":
			g := discovery.Build(inv)
			t := &bundle.Topology{Nodes: len(g.Nodes), Cyclic: g.Cyclic}
			index := map[string]int{}
			for j, n := range g.Nodes {
				index[n.ID] = j
			}
			for _, e := range g.Edges {
				t.Edges = append(t.Edges, [2]int{index[e.From], index[e.To]})
			}
			a.Topology = t
		case "metadata":
			m := &bundle.Metadata{Complete: inv.Complete, Issues: len(inv.Issues)}
			for _, f := range inv.Facts {
				if f.Kind == "manifest" {
					m.Manifests++
				}
			}
			a.Metadata = m
		case "hypotheses":
			h := &bundle.Hypotheses{}
			for _, f := range r.RootCauses {
				if _, ok := rules.Catalog[f.Code]; ok && strings.HasPrefix(f.Code, "ROOT") {
					h.IDs = append(h.IDs, f.Code)
				}
			}
			slices.Sort(h.IDs)
			h.IDs = slices.Compact(h.IDs)
			a.Hypotheses = h
		case "measurements":
			m := &bundle.Measurements{}
			for _, f := range r.Findings {
				if n, ok := history.ResourceMiB(f); ok {
					if f.Code == "SYS002" {
						m.MemoryMiB = &n
					} else {
						m.DiskMiB = &n
					}
				}
			}
			a.Measurements = m
		case "timeline", "differences":
			s, e := openStore(o)
			if e != nil {
				return nil, e
			}
			if key == "timeline" {
				t := &bundle.Timeline{}
				closed, e := s.Read(ctx, o.incident, func(sample history.Sample) error {
					if len(t.Points) >= 1024 {
						return errors.New("timeline limit")
					}
					t.Points = append(t.Points, bundle.Point{At: sample.At, Summary: sample.Report.Summary, Complete: sample.Report.Complete})
					return nil
				})
				s.Close()
				if e != nil {
					return nil, e
				}
				t.Closed = closed
				a.Timeline = t
			} else {
				b, e := s.Baseline(o.baseline)
				s.Close()
				if e != nil {
					return nil, e
				}
				c := &bundle.ChangeCounts{}
				for _, v := range history.Changes(b.Report, r) {
					switch v.State {
					case "added":
						c.Added++
					case "removed":
						c.Removed++
					case "recovered":
						c.Recovered++
					case "regressed":
						c.Regressed++
					case "unverified":
						c.Unverified++
					default:
						c.Changed++
					}
				}
				a.Changes = c
			}
		default:
			return nil, errors.New("unsupported selection")
		}
		out[name] = a
	}
	return out, nil
}
