package migrate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"exowodus/internal/archive"
	"exowodus/internal/mx"
)

func TestReplayLeavesRelayedRoomsAlone(t *testing.T) {
	const roomID, alice = "!room:example.org", "@alice:example.org"
	events := []json.RawMessage{
		json.RawMessage(`{"event_id":"$create","sender":"@alice:example.org","type":"m.room.create","state_key":"","origin_server_ts":1,"content":{"room_version":"10"}}`),
		json.RawMessage(`{"event_id":"$join","sender":"@alice:example.org","type":"m.room.member","state_key":"@alice:example.org","origin_server_ts":2,"content":{"membership":"join"}}`),
		json.RawMessage(`{"event_id":"$message","sender":"@alice:example.org","type":"m.room.message","origin_server_ts":3,"content":{"msgtype":"m.text","body":"one"}}`),
	}
	for _, tc := range []struct {
		name, state, failure string
		joined               bool
		sent                 int
	}{
		{name: "relayed", state: `{"new_room_id":"!room:example.org","done":true,"original_events":true}`},
		{name: "relay unfinished", state: `{"new_room_id":"!room:example.org"}`, failure: "--relay-name"},
		{name: "relay join unsaved", state: `{"relay_started":true}`, joined: true, failure: "--relay-name"},
		{name: "relay never joined", state: `{"relay_started":true}`, sent: 1},
		{name: "replay unfinished", state: `{"new_room_id":"!room:example.org","replayed":2}`, sent: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent := 0
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case strings.Contains(r.URL.Path, "/send/"):
					sent++
					_, _ = w.Write([]byte(`{"event_id":"$copy"}`))
				case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/state/m.room.member/"):
					if !tc.joined {
						w.WriteHeader(http.StatusNotFound)
						_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND"}`))
						return
					}
					_, _ = w.Write([]byte(`{"membership":"join"}`))
				case strings.HasSuffix(r.URL.Path, "/createRoom"):
					_, _ = w.Write([]byte(`{"room_id":"!room:example.org"}`))
				case strings.HasSuffix(r.URL.Path, "/joined_members"):
					_, _ = w.Write([]byte(`{"joined":{"@alice:example.org":{}}}`))
				case strings.HasSuffix(r.URL.Path, "/state"):
					_, _ = w.Write([]byte(`[]`))
				default:
					_, _ = w.Write([]byte(`{}`))
				}
			}))
			defer api.Close()
			a, err := archive.Create(t.TempDir(), "example.org")
			if err != nil {
				t.Fatal(err)
			}
			room := &archive.ArchivedRoom{RoomID: roomID, Version: "10", State: events[:2]}
			if err := a.WriteRoom(room); err != nil {
				t.Fatal(err)
			}
			if err := a.WriteRoomEvents(roomID, events); err != nil {
				t.Fatal(err)
			}
			state := &archive.RoomImportState{}
			if err := json.Unmarshal([]byte(tc.state), state); err != nil {
				t.Fatal(err)
			}
			if err := a.WriteRoomState(roomID, state); err != nil {
				t.Fatal(err)
			}
			c := mx.MustNew(api.URL, "as-token")
			im := &Importer{Archive: a, Dest: c, Appservice: &Appservice{Bot: "@exodus:example.org", client: c}, Migrated: map[string]bool{alice: true}}
			reports := im.ReplayRooms(t.Context(), []*archive.ArchivedRoom{room})
			if len(reports) != 1 || sent != tc.sent {
				t.Fatalf("reports=%d messages sent=%d, want %d", len(reports), sent, tc.sent)
			}
			failures := reports[0].Failures
			if tc.failure == "" {
				if len(failures) != 0 || im.rooms[roomID] != roomID || !reports[0].KeptRoomID {
					t.Fatalf("failures=%v rooms=%v", failures, im.rooms)
				}
			} else if len(failures) != 1 || !strings.Contains(failures[0].Error, tc.failure) || !im.roomFailures[roomID] {
				t.Fatalf("failures=%v", failures)
			}
		})
	}
}
