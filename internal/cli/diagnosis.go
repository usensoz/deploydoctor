package cli

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/usensoz/deploydoctor/internal/discovery"
	"github.com/usensoz/deploydoctor/internal/history"
	"github.com/usensoz/deploydoctor/internal/logs"
	"github.com/usensoz/deploydoctor/internal/report"
	"github.com/usensoz/deploydoctor/internal/rules"
)

func diagnosis(ctx context.Context, o options, r report.Report) ([]rules.Hypothesis, error) {
	hs := rules.Investigate(r.Findings, r.RootCauses)
	if root, e := os.OpenRoot(o.path); e == nil {
		inv := discovery.Inspect(ctx, root)
		root.Close()
		g := discovery.Build(inv)
		for k, h := range hs {
			if len(h.Components) == 0 || !strings.HasPrefix(h.Components[0], "service:") {
				continue
			}
			name := strings.TrimPrefix(h.Components[0], "service:")
			var nodes []string
			for _, f := range inv.Facts {
				if f.Kind == "service" && f.Name == name {
					nodes = append(nodes, f.Source+":"+name)
				}
			}
			if len(nodes) == 1 && inv.Complete {
				for _, id := range g.Affected(nodes[0]) {
					if !strings.HasPrefix(id, "project:") {
						hs[k].Components = append(hs[k].Components, id)
					}
				}
			}
		}
	}
	if o.log != "" {
		f, e := openInput(o.log)
		if e != nil {
			return nil, e
		}
		items, e := logs.Analyze(ctx, f)
		f.Close()
		if e != nil {
			return nil, e
		}
		byID := map[string]string{"ROOT003": "bind_conflict", "ROOT004": "dns", "ROOT005": "tls", "ROOT006": "db_auth", "ROOT009": "dependency", "ROOT010": "runtime", "ROOT011": "container_start", "ROOT012": "oom", "ROOT013": "disk_full", "ROOT014": "permission"}
		for k, h := range hs {
			for _, indicator := range items {
				if byID[h.ID] == indicator.Code {
					hs[k].Support = append(h.Support, "Authorized log contains the "+indicator.Code+" indicator; service identity and time alignment are unverified.")
				}
			}
		}
	}
	if o.baseline != "" {
		s, e := openStore(o)
		if e != nil {
			return nil, e
		}
		defer s.Close()
		old, e := s.Baseline(o.baseline)
		if e != nil {
			return nil, e
		}
		if !r.Complete {
			return hs, nil
		}
		b := capture(ctx, o, r, time.Now(), true)
		diff := history.Compare(old, b, o.tolerance)
		for _, c := range diff.Findings {
			if c.State == "regressed" && diff.Configuration == "equal" {
				hs = append(hs, rules.Hypothesis{ID: "ROOT016", Cause: "A diagnostic state worsened since the selected baseline.", Confidence: "suspected_low", Support: []string{old.At.Format(time.RFC3339) + " to " + b.At.Format(time.RFC3339), c.Key + " changed to " + string(c.After)}, Against: []string{}, Components: []string{c.Key}, Alternatives: []string{"Transient conditions or an unrelated change may explain the observation."}, Verify: "Compare release times and repeat the affected probe.", Remediation: "Review the deployment change after confirming reproducibility."})
			}
		}
	}
	return hs, nil
}
