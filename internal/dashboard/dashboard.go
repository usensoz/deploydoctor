// Package dashboard exposes a read-only loopback view of precomputed investigation data.
package dashboard

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

//go:embed assets/*
var files embed.FS

type Feed struct {
	mu     sync.RWMutex
	latest []byte
	seq    int
}

func (f *Feed) Publish(value any) error {
	b, e := json.Marshal(value)
	if e != nil {
		return e
	}
	if len(b) > 4<<20 {
		return errors.New("dashboard snapshot exceeds limit")
	}
	f.mu.Lock()
	f.latest = b
	f.seq++
	f.mu.Unlock()
	return nil
}
func (f *Feed) snapshot() ([]byte, int) { f.mu.RLock(); defer f.mu.RUnlock(); return f.latest, f.seq }
func Handler(host string, f *Feed) http.Handler {
	streams := make(chan struct{}, 8)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		if r.Host != host || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, "Forbidden", 403)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, e := url.Parse(origin)
			if e != nil || u.String() != "http://"+host {
				http.Error(w, "Forbidden", 403)
				return
			}
		}
		if r.Method != "GET" {
			w.Header().Set("Allow", "GET")
			http.Error(w, "Method unavailable", 405)
			return
		}
		switch r.URL.EscapedPath() {
		case "/", "/app.css", "/app.js":
			path, mime := "index.html", "text/html; charset=utf-8"
			if r.URL.Path == "/app.css" {
				path, mime = "app.css", "text/css"
			}
			if r.URL.Path == "/app.js" {
				path, mime = "app.js", "text/javascript"
			}
			b, _ := files.ReadFile("assets/" + path)
			w.Header().Set("Content-Type", mime)
			w.Write(b)
		case "/api/snapshot":
			b, _ := f.snapshot()
			if b == nil {
				http.Error(w, "Sampling", 503)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write(b)
		case "/events":
			select {
			case streams <- struct{}{}:
				defer func() { <-streams }()
			default:
				http.Error(w, "Busy", 429)
				return
			}
			fl, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "Unavailable", 503)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			t := time.NewTicker(time.Second)
			defer t.Stop()
			prev := -1
			for {
				_, seq := f.snapshot()
				if seq != prev {
					if _, e := fmt.Fprintf(w, "data: %s\n\n", strconv.Itoa(seq)); e != nil {
						return
					}
					fl.Flush()
					prev = seq
				}
				select {
				case <-r.Context().Done():
					return
				case <-t.C:
				}
			}
		default:
			http.NotFound(w, r)
		}
	})
}
func Serve(ctx context.Context, address string, feed *Feed, ready io.Writer) error {
	host, _, e := net.SplitHostPort(address)
	if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("numeric loopback address required")
	}
	ln, e := net.Listen("tcp", address)
	if e != nil {
		return e
	}
	defer ln.Close()
	server := &http.Server{Handler: Handler(ln.Addr().String(), feed), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192, BaseContext: func(net.Listener) context.Context { return ctx }}
	if _, e = fmt.Fprintf(ready, "http://%s\n", ln.Addr()); e != nil {
		return e
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			server.Shutdown(shutdown)
		case <-done:
		}
	}()
	e = server.Serve(ln)
	if e == http.ErrServerClosed {
		return nil
	}
	return e
}
