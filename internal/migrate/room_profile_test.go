package migrate

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"exowodus/internal/archive"
	"exowodus/internal/mx"
)

// Joining through the relay creates a membership with the global profile.
func TestMovedRoomKeepsRoomProfile(t *testing.T) {
	const userID, roomID = "@alice:example.org", "!room:example.org"
	for _, tc := range []struct {
		name, current string
		writes        int
	}{
		{"relayed", "Alice", 1},
		{"replayed with its profile", "Alice here", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := archive.Create(t.TempDir(), "example.org")
			if err != nil {
				t.Fatal(err)
			}
			writes := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if !strings.Contains(r.URL.Path, "/state/m.room.member/") {
					_, _ = w.Write([]byte(`{}`))
					return
				}
				if r.Method == http.MethodPut {
					writes++
					body, _ := io.ReadAll(r.Body)
					if !strings.Contains(string(body), `"Alice here"`) {
						t.Errorf("membership = %s", body)
					}
					_, _ = w.Write([]byte(`{"event_id":"$new"}`))
					return
				}
				fmt.Fprintf(w, `{"membership":"join","displayname":%q}`, tc.current)
			}))
			defer srv.Close()
			c := mx.MustNew(srv.URL, "token")
			im := &Importer{Archive: a, Dest: c, rooms: map[string]string{roomID: roomID}, sessions: map[string]destAccount{userID: {id: userID, client: c}}}
			user := &archive.User{UserID: userID, DisplayName: "Alice", Rooms: []archive.Room{
				{RoomID: roomID, Member: json.RawMessage(`{"membership":"join","displayname":"Alice here"}`)},
			}}
			job, err := im.PrepareUser(t.Context(), user)
			if err != nil {
				t.Fatal(err)
			}
			report, err := im.FinishUser(t.Context(), job, nil)
			if err != nil || len(report.Failures) != 0 {
				t.Fatalf("report=%+v error=%v", report, err)
			}
			if writes != tc.writes {
				t.Fatalf("membership written %d times, want %d", writes, tc.writes)
			}
		})
	}
}
