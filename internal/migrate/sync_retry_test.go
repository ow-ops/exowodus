package migrate

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"exowodus/internal/archive"
	"exowodus/internal/mx"
)

func TestExportRetriesSyncTimeout(t *testing.T) {
	var syncs atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/sync") {
			if r.URL.Query().Get("filter") != syncFilter || r.URL.Query().Get("set_presence") != "offline" {
				t.Errorf("sync query = %s", r.URL.RawQuery)
			}
			if syncs.Add(1) == 1 {
				<-r.Context().Done()
				return
			}
			_, _ = fmt.Fprint(w, `{"account_data":{"events":[{"type":"m.direct","content":{}}]}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{}`)
	}))
	defer server.Close()
	a, err := archive.Create(t.TempDir(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	client := mx.MustNew(server.URL, "token")
	client.Client.Timeout = time.Second
	client.DefaultHTTPBackoff = time.Millisecond
	u, err := (&Exporter{Archive: a}).ExportUser(t.Context(), &Session{UserID: "@alice:example.org", Client: client})
	if err != nil {
		t.Fatal(err)
	}
	if syncs.Load() != 2 || u.AccountData["m.direct"] == nil {
		t.Fatalf("syncs = %d, account data = %v", syncs.Load(), u.AccountData)
	}
}
