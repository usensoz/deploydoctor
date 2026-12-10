package history

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/usensoz/deploydoctor/internal/security"
)

const segmentBytes = 1 << 20
const maxSegments = 4
const maxSample = 256 << 10
const maxSlots = 16

var validName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)
var incidentID = regexp.MustCompile(`^i[0-9a-f]{20}$`)
var ErrInvalid = errors.New("invalid local record or identifier")

type Store struct{ root *os.Root }

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	s, err := os.Lstat(path)
	if err != nil || !s.IsDir() || s.Mode().Perm()&0077 != 0 && filepath.Separator == '/' {
		return nil, errors.New("state directory must be private")
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	return &Store{r}, nil
}
func (s *Store) Close() { s.root.Close() }
func (s *Store) List(kind string) ([]string, error) {
	h, e := s.root.Open(".")
	if e != nil {
		return nil, e
	}
	defer h.Close()
	entries, e := h.ReadDir(257)
	if e != nil && e != io.EOF || len(entries) > 256 {
		return nil, ErrInvalid
	}
	result := []string{}
	for _, v := range entries {
		switch kind {
		case "incident":
			if incidentID.MatchString(v.Name()) && v.IsDir() {
				result = append(result, v.Name())
			}
		case "baseline":
			n := v.Name()
			if len(n) > 5 && n[len(n)-5:] == ".json" && validName.MatchString(n[:len(n)-5]) && v.Type().IsRegular() {
				result = append(result, n[:len(n)-5])
			}
		}
	}
	slices.Sort(result)
	return result, nil
}
func (s *Store) Baseline(name string) (Sample, error) {
	var v Sample
	if !validName.MatchString(name) {
		return v, ErrInvalid
	}
	raw, e := security.Read(s.root, name+".json")
	if e != nil {
		return v, e
	}
	if json.Unmarshal(raw, &v) != nil {
		return v, ErrInvalid
	}
	return v, v.Validate()
}

// The OS releases file locks on process exit. Fail fast on concurrently
// mutating callers, leaving existing records intact for a safe retry.
func (s *Store) lock(path string) (*os.File, error) {
	f, e := s.root.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = tryLock(f); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
func (s *Store) Save(name string, v Sample) error {
	if !validName.MatchString(name) || v.Validate() != nil {
		return ErrInvalid
	}
	data, e := json.Marshal(v)
	if e != nil || len(data) > maxSample {
		return ErrInvalid
	}
	guard, e := s.lock(".mutation")
	if e != nil {
		return e
	}
	defer guard.Close()
	records, e := s.List("baseline")
	if e != nil || len(records) >= 32 {
		return errors.New("baseline quota reached")
	}
	// Only a caller holding the mutation lock may stage or publish this file.
	const staging = ".baseline-staging"
	if e = s.root.Remove(staging); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	f, e := s.root.OpenFile(staging, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer s.root.Remove(staging)
	_, e = f.Write(data)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return s.root.Link(staging, name+".json")
}
func (s *Store) RemoveBaseline(name string) error {
	if !validName.MatchString(name) {
		return ErrInvalid
	}
	guard, e := s.lock(".mutation")
	if e != nil {
		return e
	}
	defer guard.Close()
	return s.root.Remove(name + ".json")
}

type Writer struct {
	store                *Store
	ID                   string
	limit, segment, size int
	file, lease          *os.File
}

func (s *Store) Start() (*Writer, error) { return s.StartLimited(maxSlots, maxSegments) }
func (s *Store) StartLimited(sessions, segments int) (*Writer, error) {
	if sessions < 1 || sessions > maxSlots || segments < 1 || segments > maxSegments {
		return nil, ErrInvalid
	}
	guard, e := s.lock(".mutation")
	if e != nil {
		return nil, e
	}
	defer guard.Close()
	records, e := s.List("incident")
	if e != nil || len(records) >= sessions {
		return nil, errors.New("session quota reached")
	}
	var nonce [10]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return nil, e
	}
	id := "i" + hex.EncodeToString(nonce[:])
	if e = s.root.Mkdir(id, 0700); e != nil {
		return nil, e
	}
	lease, e := s.lock(id + "/active")
	if e != nil {
		s.root.RemoveAll(id)
		return nil, e
	}
	return &Writer{store: s, ID: id, limit: segments, lease: lease}, nil
}
func (w *Writer) Append(s Sample) error {
	data, e := json.Marshal(s)
	if e != nil || len(data)+1 > maxSample {
		return ErrInvalid
	}
	data = append(data, '\n')
	if w.file == nil || w.size+len(data) > segmentBytes {
		if w.file != nil {
			if e = w.file.Close(); e != nil {
				return e
			}
			w.file = nil
		}
		if w.segment == w.limit {
			return errors.New("session quota reached")
		}
		w.file, e = w.store.root.OpenFile(fmt.Sprintf("%s/%d.jsonl", w.ID, w.segment), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		w.segment++
		w.size = 0
	}
	_, e = w.file.Write(data)
	if e != nil {
		return e
	}
	w.size += len(data)
	return w.file.Sync()
}
func (w *Writer) Close() error {
	defer w.lease.Close()
	if w.file != nil {
		if err := w.file.Close(); err != nil {
			return err
		}
	}
	return w.store.root.WriteFile(w.ID+"/finished", []byte("closed\n"), 0600)
}
func (s *Store) Stop(id string) error {
	if !incidentID.MatchString(id) {
		return ErrInvalid
	}
	d, e := s.root.Lstat(id)
	if e != nil || !d.IsDir() {
		return ErrInvalid
	}
	f, e := s.root.OpenFile(id+"/stop", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(e, os.ErrExist) {
		return nil
	}
	if e != nil {
		return e
	}
	return f.Close()
}
func (w *Writer) Stopped() bool { _, e := w.store.root.Lstat(w.ID + "/stop"); return e == nil }
func (s *Store) Read(ctx context.Context, id string, visit func(Sample) error) (bool, error) {
	if !incidentID.MatchString(id) {
		return false, ErrInvalid
	}
	d, e := s.root.Lstat(id)
	if e != nil || !d.IsDir() {
		return false, ErrInvalid
	}
	for j := 0; j < maxSegments; j++ {
		file, e := security.Open(s.root, fmt.Sprintf("%s/%d.jsonl", id, j))
		if errors.Is(e, os.ErrNotExist) {
			break
		}
		if e != nil {
			return false, e
		}
		complete, e := readSegment(ctx, file, visit)
		file.Close()
		if e != nil || !complete {
			return false, e
		}
	}
	_, e = s.root.Lstat(id + "/finished")
	return e == nil, nil
}
func readSegment(ctx context.Context, file io.Reader, visit func(Sample) error) (bool, error) {
	raw, e := io.ReadAll(io.LimitReader(file, segmentBytes+1))
	if e != nil || len(raw) > segmentBytes {
		return false, ErrInvalid
	}
	r := bufio.NewReader(bytes.NewReader(raw))
	for {
		if e := ctx.Err(); e != nil {
			return false, e
		}
		line, e := r.ReadBytes('\n')
		if e == io.EOF {
			return len(line) == 0, nil
		}
		if e != nil || len(line) > maxSample {
			return false, ErrInvalid
		}
		var sample Sample
		if json.Unmarshal(line, &sample) != nil || sample.Validate() != nil {
			return false, ErrInvalid
		}
		if e = visit(sample); e != nil {
			return false, e
		}
	}
}
func (s *Store) Delete(id string) error {
	if !incidentID.MatchString(id) {
		return ErrInvalid
	}
	guard, e := s.lock(".mutation")
	if e != nil {
		return e
	}
	defer guard.Close()
	info, e := s.root.Lstat(id)
	if e != nil || !info.IsDir() {
		return ErrInvalid
	}
	lease, e := s.lock(id + "/active")
	if e != nil {
		return errors.New("recording still active")
	}
	lease.Close()
	return s.root.RemoveAll(id)
}
func Delay(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Expire applies a caller-selected retention policy only to finalized sessions.
func (s *Store) Expire(age time.Duration) error {
	if age <= 0 {
		return nil
	}
	ids, e := s.List("incident")
	if e != nil {
		return e
	}
	for _, id := range ids {
		info, e := s.root.Lstat(id + "/finished")
		if e == nil && time.Since(info.ModTime()) > age {
			if e := s.Delete(id); e != nil {
				return e
			}
		}
	}
	return nil
}
