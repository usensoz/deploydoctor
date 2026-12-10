package bundle

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/usensoz/deploydoctor/internal/report"
	"github.com/usensoz/deploydoctor/internal/rules"
)

type Point struct {
	At       time.Time
	Summary  report.Summary
	Complete bool
}
type Topology struct {
	Nodes  int
	Edges  [][2]int
	Cyclic bool
}
type Metadata struct {
	Manifests, Issues int
	Complete          bool
}
type ChangeCounts struct{ Added, Removed, Changed, Recovered, Regressed, Unverified int }
type Hypotheses struct{ IDs []string }
type Measurements struct{ MemoryMiB, DiskMiB *uint64 }
type Timeline struct {
	Points []Point
	Closed bool
}
type Attachment struct {
	Schema       int
	Timeline     *Timeline     `json:",omitempty"`
	Topology     *Topology     `json:",omitempty"`
	Metadata     *Metadata     `json:",omitempty"`
	Changes      *ChangeCounts `json:",omitempty"`
	Hypotheses   *Hypotheses   `json:",omitempty"`
	Measurements *Measurements `json:",omitempty"`
}

var attachmentNames = []string{"timeline.json", "graph.json", "metadata.json", "differences.json", "hypotheses.json", "measurements.json"}

func validAttachment(name string, b []byte) bool {
	var a Attachment
	if !strict(b, &a) || a.Schema != 1 {
		return false
	}
	expected := []bool{a.Timeline != nil, a.Topology != nil, a.Metadata != nil, a.Changes != nil, a.Hypotheses != nil, a.Measurements != nil}
	for j, v := range expected {
		if v != (name == attachmentNames[j]) {
			return false
		}
	}
	if a.Timeline != nil {
		if len(a.Timeline.Points) > 1024 {
			return false
		}
		for _, p := range a.Timeline.Points {
			if p.At.IsZero() {
				return false
			}
		}
	}
	if g := a.Topology; g != nil {
		if g.Nodes < 0 || g.Nodes > 16384 || len(g.Edges) > 16384 {
			return false
		}
		for _, e := range g.Edges {
			if min(e[0], e[1]) < 0 || max(e[0], e[1]) >= g.Nodes {
				return false
			}
		}
	}
	if h := a.Hypotheses; h != nil {
		for _, id := range h.IDs {
			if _, ok := rules.Catalog[id]; !ok || len(id) != 7 || id[:4] != "ROOT" {
				return false
			}
		}
	}
	return slices.Contains(attachmentNames, name)
}
func encodeAttachment(name string, a Attachment) ([]byte, error) {
	a.Schema = 1
	b, e := json.Marshal(a)
	if e != nil || !validAttachment(name, b) {
		return nil, invalid
	}
	return b, nil
}
