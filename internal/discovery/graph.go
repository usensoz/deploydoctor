package discovery

import (
	"fmt"
	"io"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
)

type Node struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Source     string `json:"source"`
	Status     string `json:"status"`
	Confidence string `json:"confidence"`
	Evidence   string `json:"evidence"`
}
type Edge struct {
	From       string `json:"from"`
	To         string `json:"to"`
	Source     string `json:"source"`
	Status     string `json:"status"`
	Confidence string `json:"confidence"`
	Evidence   string `json:"evidence"`
}
type Graph struct {
	Nodes  []Node   `json:"nodes"`
	Edges  []Edge   `json:"edges"`
	Order  []string `json:"dependency_first_order,omitempty"`
	Cyclic bool     `json:"cyclic"`
}

func Build(i Inventory) Graph {
	g := Graph{Nodes: []Node{}, Edges: []Edge{}}
	nodes := map[string]Node{}
	node := func(id, kind, src, status, evidence string) {
		old, ok := nodes[id]
		if !ok || old.Status == "unresolved" {
			confidence := "declared"
			if status == "unresolved" {
				confidence = "unknown"
			}
			nodes[id] = Node{id, kind, src, status, confidence, evidence}
		}
	}
	edge := func(from, to string, f Fact) {
		g.Edges = append(g.Edges, Edge{from, to, f.Source, "declared", "declared", f.Kind})
	}
	for _, f := range i.Facts {
		app := "project:" + path.Dir(f.Source)
		node(app, "project", f.Source, "observed", "manifest present")
		switch f.Kind {
		case "process", "required-env", "health-endpoint", "database", "dependency", "dev-dependency", "runtime", "toolchain", "container-port", "env-example", "framework":
			id := app + "/" + f.Kind + ":" + f.Name
			node(id, f.Kind, f.Source, "declared", f.Kind)
			edge(app, id, f)
		case "service":
			id := f.Source + ":" + f.Name
			node(id, "service", f.Source, "declared", "services")
			edge(app, id, f)
		case "service-env", "published-port", "image-family", "healthcheck":
			kind := map[string]string{"service-env": "environment-variable", "published-port": "network-endpoint", "healthcheck": "healthcheck", "image-family": "container-image"}[f.Kind]
			if f.Kind == "image-family" {
				switch f.Detail {
				case "mysql", "mariadb", "postgres":
					kind = "database"
				case "redis":
					kind = "cache"
				case "nginx", "caddy":
					kind = "reverse-proxy"
				}
			}
			id := f.Source + ":" + f.Name + "/" + kind + ":" + f.Detail
			node(id, kind, f.Source, "declared", f.Detail)
			edge(f.Source+":"+f.Name, id, f)
		case "depends-on":
			id := f.Source + ":" + f.Detail
			node(id, "service", f.Source, "unresolved", "referenced by depends_on")
			edge(f.Source+":"+f.Name, id, f)
		}
	}
	for _, n := range nodes {
		g.Nodes = append(g.Nodes, n)
	}
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].ID < g.Nodes[j].ID })
	sort.Slice(g.Edges, func(i, j int) bool {
		a, b := g.Edges[i], g.Edges[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To != b.To {
			return a.To < b.To
		}
		return a.Source < b.Source
	})
	remaining := map[string]int{}
	reverse := map[string][]string{}
	for _, e := range g.Edges {
		remaining[e.From]++
		reverse[e.To] = append(reverse[e.To], e.From)
	}
	queue := []string{}
	for _, n := range g.Nodes {
		if remaining[n.ID] == 0 {
			queue = append(queue, n.ID)
		}
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		g.Order = append(g.Order, id)
		for _, dependent := range reverse[id] {
			remaining[dependent]--
			if remaining[dependent] == 0 {
				queue = append(queue, dependent)
			}
		}
	}
	g.Cyclic = len(g.Order) != len(g.Nodes)
	if g.Cyclic {
		g.Order = nil
	}
	return g
}
func (g Graph) Affected(id string) []string {
	reverse := map[string][]string{}
	for _, e := range g.Edges {
		reverse[e.To] = append(reverse[e.To], e.From)
	}
	seen := map[string]bool{id: true}
	queue := []string{id}
	out := []string{}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, dep := range reverse[current] {
			if !seen[dep] {
				seen[dep] = true
				queue = append(queue, dep)
				out = append(out, dep)
			}
		}
	}
	slices.Sort(out)
	return out
}
func (g Graph) Render(w io.Writer, format string) error {
	ids := map[string]int{}
	var b strings.Builder
	if format == "dot" {
		b.WriteString("digraph deployment {\n")
	} else {
		b.WriteString("flowchart TD\n")
	}
	for idx, n := range g.Nodes {
		ids[n.ID] = idx
		if format == "dot" {
			fmt.Fprintf(&b, "  n%d [label=%s];\n", idx, strconv.Quote(n.ID))
		} else {
			fmt.Fprintf(&b, "  n%d[%s]\n", idx, strconv.Quote(n.ID))
		}
	}
	for _, e := range g.Edges {
		if format == "dot" {
			fmt.Fprintf(&b, "  n%d -> n%d;\n", ids[e.From], ids[e.To])
		} else {
			fmt.Fprintf(&b, "  n%d --> n%d\n", ids[e.From], ids[e.To])
		}
	}
	if format == "dot" {
		b.WriteString("}\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
