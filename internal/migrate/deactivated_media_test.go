package migrate

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"exowodus/internal/archive"
	"exowodus/internal/mx"
)

func TestExportDeactivatedKeepsMedia(t *testing.T) {
	const userID = "@gone:example.org"
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/users/"+userID+"/media"):
			_, _ = w.Write([]byte(`{"media":[{"media_id":"file","media_type":"application/octet-stream","upload_name":"a.bin"},{"media_id":"bad","media_type":"image/png","quarantined_by":"@admin:example.org"}]}`))
		case strings.HasSuffix(r.URL.Path, "/example.org/file"):
			_, _ = w.Write([]byte("encrypted"))
		case strings.HasSuffix(r.URL.Path, "/versions"):
			_, _ = w.Write([]byte(`{"versions":["v1.11"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND"}`))
		}
	}))
	defer api.Close()
	a, err := archive.Create(t.TempDir(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	e := &Exporter{Archive: a, Admin: mx.MustNew(api.URL, "admin")}
	if _, err := e.ExportDeactivated(t.Context(), userID); err != nil {
		t.Fatal(err)
	}
	u, err := a.ReadUser(userID)
	if err != nil || !u.Deactivated || len(u.Media) != 1 || u.Media[0].MXC != "mxc://example.org/file" || u.Media[0].Filename != "a.bin" {
		t.Fatalf("user=%+v err=%v", u, err)
	}
	if data, err := os.ReadFile(filepath.Join(a.UserDir(userID), u.Media[0].File)); err != nil || string(data) != "encrypted" {
		t.Fatalf("media=%q err=%v", data, err)
	}
	if !e.isQuarantined("mxc://example.org/bad") {
		t.Fatal("quarantined media was not recorded")
	}
}
