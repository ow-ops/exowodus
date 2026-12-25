package migrate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"exowodus/internal/archive"
	"exowodus/internal/mx"
)

func TestToDeviceDeliverySavesInBatchesAndResumes(t *testing.T) {
	const total, canceledAt = 2500, 1500
	a, err := archive.Create(t.TempDir(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	srv := &archive.Server{}
	for i := range total {
		srv.ToDevice = append(srv.ToDevice, archive.ToDevice{Key: fmt.Sprint(i), Sender: "@alice:example.org", Recipient: "@bob:other.org", DeviceID: "PHONE", Type: "m.room.encrypted", Content: json.RawMessage(`{}`)})
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sent, saves := 0, 0
	var last os.FileInfo
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sent++
		if info, err := os.Stat(filepath.Join(a.Dir, "server-import.json")); err == nil && (last == nil || !os.SameFile(last, info)) {
			last = info
			saves++
		}
		if sent == canceledAt {
			cancel()
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	defer api.Close()
	client := mx.MustNew(api.URL, "token")
	im := &Importer{Archive: a, Migrated: map[string]bool{"@alice:example.org": true}, Admin: &ContinuwuityAdmin{client: client, bot: "@conduit:example.org"}, Appservice: &Appservice{Bot: "@exodus:example.org", client: client}}
	deliver := func(ctx context.Context) (int, []Failure) {
		state, err := a.ReadServerState()
		if err != nil {
			t.Fatal(err)
		}
		if state.ToDevice == nil {
			state.ToDevice = map[string]bool{}
		}
		var failures []Failure
		im.deliverToDevice(ctx, srv, state, &failures)
		saved, err := a.ReadServerState()
		if err != nil {
			t.Fatal(err)
		}
		return len(saved.ToDevice), failures
	}
	// The canceled request itself may not be recorded as delivered.
	saved, failures := deliver(ctx)
	if saved < canceledAt-1 || len(failures) == 0 {
		t.Fatalf("saved %d of %d deliveries with %d failures", saved, canceledAt, len(failures))
	}
	if saves != 1 {
		t.Fatalf("saved %d times while sending %d messages", saves, sent)
	}
	before := sent
	if done, failures := deliver(t.Context()); done != total || len(failures) != 0 {
		t.Fatalf("saved %d deliveries with %d failures", done, len(failures))
	}
	if resent := sent - before; resent != total-saved {
		t.Fatalf("sent %d messages after resuming, want %d", resent, total-saved)
	}
}
