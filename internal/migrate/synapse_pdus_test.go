package migrate

import (
	"database/sql"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"exowodus/internal/archive"
	"exowodus/internal/relay"
)

const (
	synapseRoom    = "!hJdb7xlELIXY34O_6gH-b9gIlii5HxQqBA41NvZGHTE"
	synapseCreate  = `{"auth_events":[],"content":{"m.federate":true,"room_version":"12"},"depth":1,"hashes":{"sha256":"VrIta1jPWyyrhVnorYQ6cJTOHGegIoFJvhJNpOkS7Sg"},"origin_server_ts":123456789,"prev_events":[],"room_id":"!hJdb7xlELIXY34O_6gH-b9gIlii5HxQqBA41NvZGHTE","sender":"@alice:example.org","state_key":"","type":"m.room.create"}`
	synapseMessage = `{"auth_events":[],"content":{"body":"hello","msgtype":"m.text"},"depth":1,"hashes":{"sha256":"4U1qKjD+hkK7t3fcQnSrixaNtCrhdJTDvQoNoIGgVBY"},"origin_server_ts":123456789,"prev_events":[],"room_id":"!room:example.org","sender":"@alice:example.org","type":"m.room.message"}`
)

func synapseRoomFixture(t *testing.T, events []relay.EventJSON) (*Exporter, *archive.Archive) {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, stmt := range []string{
		`CREATE TABLE events (event_id TEXT, room_id TEXT, topological_ordering INTEGER, stream_ordering INTEGER, rejection_reason TEXT)`,
		`CREATE TABLE event_json (event_id TEXT, room_id TEXT, json TEXT)`,
		`CREATE TABLE rejections (event_id TEXT)`,
		`CREATE TABLE event_to_state_groups (event_id TEXT, state_group INTEGER)`,
		`CREATE TABLE state_groups_state (state_group INTEGER, room_id TEXT, type TEXT, state_key TEXT, event_id TEXT)`,
		`CREATE TABLE state_group_edges (state_group INTEGER, prev_state_group INTEGER)`,
		`CREATE TABLE state_groups (id INTEGER, room_id TEXT)`,
		`CREATE TABLE event_forward_extremities (event_id TEXT, room_id TEXT)`,
		`CREATE TABLE current_state_events (room_id TEXT, type TEXT, state_key TEXT, event_id TEXT)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	for i, ev := range events {
		if _, err := db.Exec(`INSERT INTO events VALUES (?, ?, ?, ?, NULL)`, ev.EventID, synapseRoom, i, i); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO event_json VALUES (?, ?, ?)`, ev.EventID, synapseRoom, string(ev.PDU)); err != nil {
			t.Fatal(err)
		}
	}
	for _, stmt := range []string{
		`INSERT INTO current_state_events VALUES ('` + synapseRoom + `', 'm.room.create', '', '$hJdb7xlELIXY34O_6gH-b9gIlii5HxQqBA41NvZGHTE')`,
		`INSERT INTO event_to_state_groups VALUES ('$hJdb7xlELIXY34O_6gH-b9gIlii5HxQqBA41NvZGHTE', 1), ('$3eajWN6Kz4CKpnf6gp3a4MsuUpMShqh_5QcwW7HZsAg', 3)`,
		// 1 holds state, 2 extends it, 3 has no delta, 4 is empty, 5 is another room's.
		`INSERT INTO state_groups VALUES (1, '` + synapseRoom + `'), (2, '` + synapseRoom + `'), (3, '` + synapseRoom + `'), (4, '` + synapseRoom + `'), (5, '!other:example.org')`,
		`INSERT INTO state_group_edges VALUES (2, 1), (3, 2), (5, 1)`,
		`INSERT INTO state_groups_state VALUES
			(1, '` + synapseRoom + `', 'm.room.create', '', '$hJdb7xlELIXY34O_6gH-b9gIlii5HxQqBA41NvZGHTE'),
			(1, '` + synapseRoom + `', 'm.room.member', '@alice:example.org', '$join'),
			(2, '` + synapseRoom + `', 'm.room.name', '', '$name'),
			(5, '!other:example.org', 'm.room.name', '', '$other')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	a, err := archive.Create(t.TempDir(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	return &Exporter{Archive: a, DB: &SynapseDB{db: db}}, a
}

func TestSynapseRoomPDUsRedactedAndLoadable(t *testing.T) {
	e, a := synapseRoomFixture(t, []relay.EventJSON{
		{EventID: "$hJdb7xlELIXY34O_6gH-b9gIlii5HxQqBA41NvZGHTE", PDU: json.RawMessage(synapseCreate)},
		{EventID: "$3eajWN6Kz4CKpnf6gp3a4MsuUpMShqh_5QcwW7HZsAg", PDU: json.RawMessage(synapseMessage)},
	})
	redacted := json.RawMessage(`{"event_id":"$3eajWN6Kz4CKpnf6gp3a4MsuUpMShqh_5QcwW7HZsAg","type":"m.room.message","content":{},"unsigned":{"redacted_because":{"event_id":"$redaction"}}}`)
	if err := a.WriteRoomEvents(synapseRoom, []json.RawMessage{redacted}); err != nil {
		t.Fatal(err)
	}
	if mismatched, err := e.writeSynapseRoomPDUs(t.Context(), synapseRoom, "12"); err != nil || mismatched != 0 {
		t.Fatalf("mismatched=%d err=%v", mismatched, err)
	}
	var data relay.RoomData
	if ok, err := a.ReadRoomPDUs(synapseRoom, &data); err != nil || !ok || len(data.Events) != 2 {
		t.Fatalf("events=%d err=%v", len(data.Events), err)
	}
	if data.Events[0].EventID != "$hJdb7xlELIXY34O_6gH-b9gIlii5HxQqBA41NvZGHTE" || strings.Contains(string(data.Events[1].PDU), "hello") {
		t.Fatalf("unexpected events: %s", data.Events)
	}
	wantGroups := map[int64]relay.Group{
		1: {State: map[string]string{relay.StateKey("m.room.create", ""): "$hJdb7xlELIXY34O_6gH-b9gIlii5HxQqBA41NvZGHTE", relay.StateKey("m.room.member", "@alice:example.org"): "$join"}},
		2: {Prev: 1, State: map[string]string{relay.StateKey("m.room.name", ""): "$name"}},
		3: {Prev: 2},
	}
	if !reflect.DeepEqual(data.Groups, wantGroups) {
		t.Fatalf("groups=%+v", data.Groups)
	}
	wantEventGroups := map[string]int64{"$hJdb7xlELIXY34O_6gH-b9gIlii5HxQqBA41NvZGHTE": 1, "$3eajWN6Kz4CKpnf6gp3a4MsuUpMShqh_5QcwW7HZsAg": 3}
	if !reflect.DeepEqual(data.EventGroups, wantEventGroups) {
		t.Fatalf("event groups=%v", data.EventGroups)
	}
	rl := relay.New("relay.test", "example.org", nil, nil)
	if err := rl.AddRoomFile(synapseRoom, "12", a.RoomPDUsPath(synapseRoom)); err != nil {
		t.Fatal(err)
	}
	rl.RemoveRoom(synapseRoom)
}

func TestSynapseRoomPDUsSkippedOnMismatch(t *testing.T) {
	e, a := synapseRoomFixture(t, []relay.EventJSON{
		{EventID: "$hJdb7xlELIXY34O_6gH-b9gIlii5HxQqBA41NvZGHTE", PDU: json.RawMessage(synapseCreate)},
		{EventID: "$changed", PDU: json.RawMessage(synapseMessage)},
	})
	if err := a.WriteRoomEvents(synapseRoom, nil); err != nil {
		t.Fatal(err)
	}
	if mismatched, err := e.writeSynapseRoomPDUs(t.Context(), synapseRoom, "12"); err != nil || mismatched != 1 {
		t.Fatalf("mismatched=%d err=%v", mismatched, err)
	}
	if _, err := os.Stat(a.RoomPDUsPath(synapseRoom)); !os.IsNotExist(err) {
		t.Fatalf("PDUs written despite mismatch: %v", err)
	}
	if _, err := os.Stat(a.RoomPDUsPath(synapseRoom) + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temporary file left behind: %v", err)
	}
}

func TestSynapseToDeviceStreamsInOrder(t *testing.T) {
	e, a := synapseRoomFixture(t, nil)
	for _, stmt := range []string{
		`CREATE TABLE device_inbox (stream_id INTEGER, user_id TEXT, device_id TEXT, message_json TEXT)`,
		`CREATE TABLE device_federation_outbox (stream_id INTEGER, destination TEXT, messages_json TEXT)`,
		`INSERT INTO device_inbox VALUES (2, '@alice:example.org', 'B', '{"sender":"@bob:example.org","type":"t","content":{"n":2}}'), (1, '@alice:example.org', 'A', '{"sender":"@bob:example.org","type":"t","content":{"n":1}}')`,
		`INSERT INTO device_federation_outbox VALUES (3, 'remote.example', '{"sender":"@alice:example.org","type":"t","messages":{"@z:remote.example":{"D":{"n":4}},"@y:remote.example":{"C":{"n":3}}}}')`,
	} {
		if _, err := e.DB.db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	count, err := a.WriteToDevice(e.DB.ToDevice(t.Context()))
	if err != nil || count != 4 {
		t.Fatalf("count=%d err=%v", count, err)
	}
	var keys []string
	for m, err := range a.ToDeviceIter(&archive.Server{ToDeviceMessages: count}) {
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, m.Key)
	}
	want := []string{"inbox/1/@alice:example.org/A", "inbox/2/@alice:example.org/B", "outbox/remote.example/3/@y:remote.example/C", "outbox/remote.example/3/@z:remote.example/D"}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("keys=%v", keys)
	}
	// Stopping early must end the scan rather than keep yielding.
	for range e.DB.ToDevice(t.Context()) {
		break
	}
}
