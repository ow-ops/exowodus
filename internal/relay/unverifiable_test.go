package relay

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"go.mau.fi/util/jsontime"
	"maunium.net/go/mautrix/federation"
	"maunium.net/go/mautrix/federation/pdu"
	"maunium.net/go/mautrix/id"

	"exowodus/internal/mx"
)

func TestUnverifiable(t *testing.T) {
	const roomID, version, peer = "!room:remote.test", "11", "destination.test"
	document := func(server string, key *federation.SigningKey) map[string]any {
		return map[string]any{
			"server_name": server, "valid_until_ts": time.Now().Add(time.Hour).UnixMilli(),
			"verify_keys": map[string]any{string(key.ID): map[string]any{"key": key.Pub}},
		}
	}
	peerKey := federation.GenerateSigningKey()
	held := []any{}
	cached := map[string][]json.RawMessage{}
	data := RoomData{CurrentState: map[string]string{}}
	add := func(server string, key *federation.SigningKey, auth ...id.EventID) string {
		p := &pdu.PDU{
			RoomID: roomID, Sender: id.UserID("@user:" + server), Type: "m.room.message", Content: json.RawMessage(`{"body":"hi"}`),
			OriginServerTS: jsontime.UnixMilliNow().UnixMilli(), Depth: 1, AuthEvents: auth, PrevEvents: []id.EventID{},
		}
		if p.AuthEvents == nil {
			p.AuthEvents = []id.EventID{}
		}
		if err := p.FillContentHash(); err != nil {
			t.Fatal(err)
		}
		if err := p.Sign(version, server, key.ID, key.Priv); err != nil {
			t.Fatal(err)
		}
		eventID, err := p.GetEventID(version)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		data.Events = append(data.Events, EventJSON{EventID: string(eventID), PDU: raw})
		return string(eventID)
	}
	key := func() *federation.SigningKey {
		k := federation.GenerateSigningKey()
		k.ID = "ed25519:1"
		return k
	}
	known, replaced, onlyArchived, gone := key(), key(), key(), key()
	held = append(held, document("known.test", known), document("replaced.test", key()))
	for server, k := range map[string]*federation.SigningKey{"replaced.test": replaced, "archived.test": onlyArchived} {
		raw, err := json.Marshal(document(server, k))
		if err != nil {
			t.Fatal(err)
		}
		cached[server] = []json.RawMessage{raw}
	}
	hyphenated := key()
	unreadable := document("hyphen.test", hyphenated)
	unreadable["old_verify_keys"] = map[string]any{"ed25519:old-key": map[string]any{"key": hyphenated.Pub, "expired_ts": 1}}
	raw, err := json.Marshal(unreadable)
	if err != nil {
		t.Fatal(err)
	}
	cached["hyphen.test"] = []json.RawMessage{raw}
	refused := add("hyphen.test", hyphenated)
	good, archived := add("known.test", known), add("archived.test", onlyArchived)
	lost, unknown := add("replaced.test", replaced), add("gone.test", gone)
	dependent := add("known.test", known, id.EventID(lost))

	rl := New("relay.test", "source.test", federation.GenerateSigningKey(), cached)
	if err := rl.AddRoom(roomID, version, data); err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/_matrix/key/v2/query" {
			_ = json.NewEncoder(w).Encode(map[string]any{"server_keys": held})
			return
		}
		_ = json.NewEncoder(w).Encode(peerKey.GenerateKeyResponse(peer, nil))
	}))
	defer api.Close()
	if err := rl.Trust(t.Context(), peer, mx.MustNew(api.URL, "")); err != nil {
		t.Fatal(err)
	}
	got, err := rl.Unverifiable(t.Context(), roomID, []string{good, archived, lost, unknown, dependent, refused})
	if want := []string{lost, unknown, dependent, refused}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("unverifiable=%v error=%v, want %v", got, err, want)
	}
}
