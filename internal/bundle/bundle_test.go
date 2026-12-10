package bundle

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"

	d "github.com/usensoz/deploydoctor/internal/diagnostics"
	"github.com/usensoz/deploydoctor/internal/report"
)

func TestIntegrity(t *testing.T) {
	var b bytes.Buffer
	r := report.New("test", []d.Finding{d.New("SYS001", d.Pass, "secret-title", "private log", "", "")}, nil, true)
	if e := Create(&b, r); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(b.String(), "private log") {
		t.Fatal("raw evidence retained")
	}
	if _, e := Verify(bytes.NewReader(b.Bytes()), int64(b.Len())); e != nil {
		t.Fatal(e)
	}
	i := bytes.Index(b.Bytes(), []byte("SYS001"))
	b.Bytes()[i] = 'Z'
	if _, e := Verify(bytes.NewReader(b.Bytes()), int64(b.Len())); e == nil {
		t.Fatal("tampering accepted")
	}
}
func TestRejectTraversal(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	z.Create("../manifest.json")
	z.Create("observations.json")
	z.Close()
	if _, e := Verify(bytes.NewReader(b.Bytes()), int64(b.Len())); e == nil {
		t.Fatal("unsafe path")
	}
}
func FuzzVerify(f *testing.F) {
	f.Add([]byte("PK"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) < MaxBytes {
			Verify(bytes.NewReader(b), int64(len(b)))
		}
	})
}
func TestAdditionalEvidence(t *testing.T) {
	var b bytes.Buffer
	r := report.New("test", []d.Finding{}, nil, true)
	e := Write(&b, r, map[string]Attachment{"graph.json": {Topology: &Topology{Nodes: 2, Edges: [][2]int{{0, 1}}}}})
	if e != nil {
		t.Fatal(e)
	}
	m, e := Verify(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if e != nil || len(m.Files) != 2 {
		t.Fatal(m, e)
	}
	if Write(&b, r, map[string]Attachment{"../extra": {Metadata: &Metadata{}}}) == nil {
		t.Fatal("invalid attachment accepted")
	}
}
