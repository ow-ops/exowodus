package proxy

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"exowodus/internal/archive"
)

func TestUnixUpstream(t *testing.T) {
	// t.TempDir can exceed the socket path limit on macOS.
	dir, err := os.MkdirTemp("", "exo")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "hs.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_matrix/client/versions" || r.Host != "matrix.example.org" {
			t.Errorf("unexpected upstream request: %s %s", r.Host, r.URL)
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	_ = upstream.Listener.Close()
	upstream.Listener = listener
	upstream.Start()
	defer upstream.Close()

	a, err := archive.Create(t.TempDir(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse("unix://" + path)
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(a, u, "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	w := httptest.NewRecorder()
	p.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://matrix.example.org/_matrix/client/versions", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("HTTP %d: %s", w.Code, w.Body)
	}
}
