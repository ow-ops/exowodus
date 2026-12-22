package migrate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"maunium.net/go/mautrix"

	"exowodus/internal/mx"
)

const (
	testCreateEvent = `{"event_id":"$create","sender":"@alice:example.org","type":"m.room.create","state_key":"","origin_server_ts":1,"content":{"room_version":"10"}}`
	testDummyEvent  = `{"event_id":"$dummy","sender":"@bob:remote.test","type":"org.matrix.dummy_event","origin_server_ts":2,"content":{}}`
	testLaterEvent  = `{"event_id":"$message","sender":"@alice:example.org","type":"m.room.message","origin_server_ts":3,"content":{"body":"one"}}`
)

func TestRelayAcceptsHiddenDummyEvents(t *testing.T) {
	for _, tc := range []struct {
		name, served, missing string
	}{
		{"dummy hidden", testLaterEvent + "," + testCreateEvent, ""},
		{"dummy served", testLaterEvent + "," + testDummyEvent + "," + testCreateEvent, ""},
		{"message missing", testCreateEvent, "$message"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Query().Get("from") != "" {
					_, _ = w.Write([]byte(`{"chunk":[]}`))
					return
				}
				_, _ = w.Write([]byte(`{"end":"next","chunk":[` + tc.served + `]}`))
			}))
			defer api.Close()
			readers := []*mautrix.Client{mx.MustNew(api.URL, "token")}
			archived := []json.RawMessage{json.RawMessage(testCreateEvent), json.RawMessage(testDummyEvent), json.RawMessage(testLaterEvent)}
			_, backfillErr := backfillRoomEvents(t.Context(), readers, "!room:example.org", roomEventSequence(archived))
			verifyErr := verifyOriginalRoomEvents(t.Context(), readers, "!room:example.org", "10", roomEventSequence(archived))
			for _, err := range []error{backfillErr, verifyErr} {
				if tc.missing == "" && err != nil || tc.missing != "" && (err == nil || !strings.Contains(err.Error(), tc.missing)) {
					t.Fatalf("backfill=%v verify=%v", backfillErr, verifyErr)
				}
			}
		})
	}
}

func TestTimelineComparisonAllowsHiddenDummyEvents(t *testing.T) {
	const roomID = "!room:example.org"
	room := &tuwunelRoomIndex{events: map[string]json.RawMessage{}, timeline: map[string]bool{}}
	for id, raw := range map[string]string{"$create": testCreateEvent, "$dummy": testDummyEvent, "$message": testLaterEvent} {
		room.events[id], room.timeline[id] = json.RawMessage(raw), true
	}
	d := &TuwunelDump{relayRooms: map[string]*tuwunelRoomIndex{roomID: room}}
	if err := d.compareTimeline(t.Context(), roomID, roomEventSequence([]json.RawMessage{json.RawMessage(testCreateEvent), json.RawMessage(testLaterEvent)})); err != nil {
		t.Fatalf("hidden dummy rejected: %v", err)
	}
	if err := d.compareTimeline(t.Context(), roomID, roomEventSequence([]json.RawMessage{json.RawMessage(testCreateEvent)})); err == nil {
		t.Fatal("missing message accepted")
	}
}
