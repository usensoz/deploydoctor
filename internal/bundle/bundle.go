// Package bundle archives a typed, redacted projection of a diagnostic report.
package bundle

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"

	"github.com/usensoz/deploydoctor/internal/report"
	"github.com/usensoz/deploydoctor/internal/rules"
)

const MaxBytes = 1 << 20

type Entry struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Schema int    `json:"schema_version"`
}
type Manifest struct {
	Schema int     `json:"schema_version"`
	Files  []Entry `json:"files"`
}
type Observation struct{ Code, Severity string }
type Artifact struct {
	Schema       int
	Complete     bool
	Observations []Observation
}

var invalid = errors.New("invalid or unsupported evidence archive")

func hash(b []byte) string                      { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func Create(w io.Writer, r report.Report) error { return Write(w, r, nil) }
func Write(w io.Writer, r report.Report, extra map[string]Attachment) error {
	a := Artifact{Schema: 1, Complete: r.Complete, Observations: []Observation{}}
	for _, f := range r.Findings {
		if _, ok := rules.Catalog[f.Code]; !ok || !slices.Contains([]string{"pass", "warn", "fail", "skip"}, string(f.Severity)) {
			return invalid
		}
		a.Observations = append(a.Observations, Observation{f.Code, string(f.Severity)})
	}
	data, e := json.Marshal(a)
	if e != nil || len(data) > MaxBytes/2 {
		return invalid
	}
	files := map[string][]byte{"observations.json": data}
	names := []string{"observations.json"}
	for name, attachment := range extra {
		if !slices.Contains(attachmentNames, name) {
			return invalid
		}
		v, err := encodeAttachment(name, attachment)
		if err != nil || len(v) > MaxBytes/2 {
			return invalid
		}
		files[name] = v
		names = append(names, name)
	}
	slices.Sort(names)
	m := Manifest{Schema: 1}
	size := 0
	for _, name := range names {
		m.Files = append(m.Files, Entry{name, hash(files[name]), 1})
		size += len(files[name])
	}
	if size > MaxBytes-8192 {
		return invalid
	}
	files["manifest.json"], _ = json.Marshal(m)
	z := zip.NewWriter(w)
	for _, name := range append([]string{"manifest.json"}, names...) {
		f, e := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if e != nil {
			return e
		}
		if _, e = f.Write(files[name]); e != nil {
			return e
		}
	}
	return z.Close()
}
func strict(b []byte, v any) bool {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF
}
func Verify(r io.ReaderAt, n int64) (Manifest, error) {
	var m Manifest
	if n > MaxBytes || n < 0 {
		return m, invalid
	}
	z, e := zip.NewReader(r, n)
	if e != nil || len(z.File) < 2 || len(z.File) > len(attachmentNames)+2 {
		return m, invalid
	}
	files := map[string][]byte{}
	for _, f := range z.File {
		if f.Method != zip.Store || !f.Mode().IsRegular() || f.UncompressedSize64 > MaxBytes/2 || (f.Name != "manifest.json" && f.Name != "observations.json" && !slices.Contains(attachmentNames, f.Name)) || files[f.Name] != nil {
			return m, invalid
		}
		rd, e := f.Open()
		if e != nil {
			return m, invalid
		}
		b, e := io.ReadAll(io.LimitReader(rd, MaxBytes/2+1))
		rd.Close()
		if e != nil || len(b) > MaxBytes/2 {
			return m, invalid
		}
		files[f.Name] = b
	}
	if !strict(files["manifest.json"], &m) || m.Schema != 1 || len(m.Files) != len(files)-1 {
		return Manifest{}, invalid
	}
	seen := map[string]bool{}
	for _, entry := range m.Files {
		b, ok := files[entry.Name]
		if !ok || entry.Name == "manifest.json" || seen[entry.Name] || entry.Schema != 1 || entry.SHA256 != hash(b) {
			return Manifest{}, invalid
		}
		seen[entry.Name] = true
		if entry.Name != "observations.json" && !validAttachment(entry.Name, b) {
			return Manifest{}, invalid
		}
	}
	var a Artifact
	if !strict(files["observations.json"], &a) || a.Schema != 1 || len(a.Observations) > 4096 {
		return Manifest{}, invalid
	}
	for _, f := range a.Observations {
		if _, ok := rules.Catalog[f.Code]; !ok || !slices.Contains([]string{"pass", "warn", "fail", "skip"}, f.Severity) {
			return Manifest{}, invalid
		}
	}
	return m, nil
}
