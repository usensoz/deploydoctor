package dashboard

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPBoundary(t *testing.T) {
	feed := new(Feed)
	feed.Publish(map[string]string{"a": "<script>"})
	const addr = "127.0.0.1:8080"
	h := Handler(addr, feed)
	for _, c := range []struct {
		method, path, host, origin string
		want                       int
	}{{"GET", "/", addr, "", 200}, {"GET", "/api/snapshot", addr, "http://" + addr, 200}, {"GET", "/app.js", addr, "", 200}, {"GET", "/api/snapshot", "untrusted.example", "", 403}, {"GET", "/api/snapshot", addr, "https://example.com", 403}, {"POST", "/", addr, "", 405}, {"GET", "/%2e%2e/secret", addr, "", 404}} {
		r := httptest.NewRequest(c.method, c.path, nil)
		r.Host = c.host
		r.Header.Set("Origin", c.origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatal(c, w.Code)
		}
	}
}
