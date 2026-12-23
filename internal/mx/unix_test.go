package mx

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestUnixSocket(t *testing.T) {
	// t.TempDir can exceed the socket path limit on macOS.
	dir, err := os.MkdirTemp("", "exo")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "a b.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_matrix/client/v3/account/whoami" || r.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("unexpected request: %s", r.URL)
		}
		_, _ = w.Write([]byte(`{"user_id":"@alice:example.org"}`))
	}))
	_ = srv.Listener.Close()
	srv.Listener = listener
	srv.Start()
	defer srv.Close()

	c, err := New("unix://"+path, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := As(WithToken(c, "token"), "@alice:example.org").Whoami(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidUnixSocket(t *testing.T) {
	for _, raw := range []string{"unix://", "unix:relative.sock", "unix://run/hs.sock", "unix:///run/hs.sock?x=y"} {
		if _, err := New(raw, ""); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}
