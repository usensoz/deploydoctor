package discovery

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/usensoz/deploydoctor/internal/config"
)

// Audit returns verifiable inconsistencies and qualified observations from the same inventory as the graph.
func Audit(inv Inventory) []Issue {
	out := slices.Clone(inv.Issues)
	groups := map[string][]Fact{}
	for _, f := range inv.Facts {
		switch f.Kind {
		case "audit":
			out = append(out, Issue{f.Source, f.Name + ": " + f.Detail})
		case "runtime":
			dir := path.Dir(f.Source)
			k := dir + ":" + f.Name
			groups[k] = append(groups[k], f)
		}
	}
	for _, facts := range groups {
		for _, f := range facts {
			if !exactVersion.MatchString(strings.TrimPrefix(f.Detail, "=")) {
				continue
			}
			for _, other := range facts {
				if !config.Matches(strings.TrimPrefix(f.Detail, "="), other.Detail) {
					out = append(out, Issue{other.Source, fmt.Sprintf("%s requirement conflicts with the exact version in %s", f.Name, f.Source)})
				}
			}
		}
	}
	g := Build(inv)
	if g.Cyclic {
		out = append(out, Issue{"Compose", "declared dependency cycle"})
	}
	for _, n := range g.Nodes {
		if n.Status == "unresolved" {
			out = append(out, Issue{n.Source, "unresolved dependency " + n.ID})
		}
	}
	slices.SortFunc(out, func(a, b Issue) int {
		if a.Source != b.Source {
			return cmp.Compare(a.Source, b.Source)
		}
		return cmp.Compare(a.Message, b.Message)
	})
	return slices.Compact(out)
}
func location(src string, line int) string {
	if line > 0 {
		return src + ":" + strconv.Itoa(line)
	}
	return src
}
