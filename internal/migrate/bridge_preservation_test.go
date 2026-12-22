package migrate

import (
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"exowodus/internal/archive"
)

func TestBridgePreservationRefusesReplayBeforeRequests(t *testing.T) {
	for _, mode := range []string{"missing queue check", "different registration", "no relay", "changed room", "changed event", "missing key", "missing PDUs"} {
		t.Run(mode, func(t *testing.T) {
			a, err := archive.Create(t.TempDir(), "example.org")
			if err != nil {
				t.Fatal(err)
			}
			b, err := parseBridge([]byte(testBridgeRegistration), nil)
			if err != nil {
				t.Fatal(err)
			}
			im := &Importer{Archive: a, Admin: &ContinuwuityAdmin{bot: "@conduit:example.org"}, Bridges: []*Bridge{b}}
			srv := &archive.Server{BridgeQueuesDrained: true, AppserviceRegistrations: []string{testBridgeRegistration}}
			room := &archive.ArchivedRoom{RoomID: "!portal:example.org", Version: "10"}
			state := &archive.RoomImportState{}
			hasRelay := true
			switch mode {
			case "missing queue check":
				srv.BridgeQueuesDrained = false
			case "different registration":
				srv.AppserviceRegistrations = nil
			case "no relay":
				hasRelay = false
			case "changed room":
				state.NewRoomID = "!replacement:example.org"
			case "changed event":
				state.Events = map[string]string{"$old": "$new"}
			case "missing PDUs":
				if err := a.WriteSigningKey("ed25519 test AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); err != nil {
					t.Fatal(err)
				}
			}
			if err := a.WriteRoomState(room.RoomID, state); err != nil {
				t.Fatal(err)
			}
			if err := im.CheckBridgePreservation(t.Context(), []*archive.ArchivedRoom{room}, srv, hasRelay); err == nil {
				t.Fatal("unsafe bridge migration accepted")
			}
			reports := im.ReplayRooms(t.Context(), []*archive.ArchivedRoom{room})
			if len(reports) != 1 || len(reports[0].Failures) != 1 || reports[0].Failures[0].Step != "bridge_preservation" {
				t.Fatalf("replay was not blocked: %+v", reports)
			}
		})
	}
}

func TestSynapseBridgeSourceMustDrain(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, statement := range []string{
		`CREATE TABLE appservice_stream_position (stream_ordering BIGINT)`,
		`CREATE TABLE events (stream_ordering BIGINT)`,
		`CREATE TABLE application_services_txns (as_id TEXT, txn_id BIGINT, event_ids TEXT)`,
		`CREATE TABLE application_services_state (as_id TEXT, state TEXT)`,
		`INSERT INTO appservice_stream_position VALUES (4)`,
		`INSERT INTO events VALUES (5)`,
		`INSERT INTO application_services_txns VALUES ('bridge',1,'["$event"]')`,
		`INSERT INTO application_services_txns VALUES ('bridge',2,'[]')`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	source := &SynapseDB{db: db}
	bridges := []*Bridge{{ID: "bridge", URL: "http://bridge"}}
	// Synapse never advances its position for bridges without a URL.
	if err := source.CheckAppserviceQueues(t.Context(), []*Bridge{{ID: "no-url"}}); err != nil {
		t.Fatalf("bridge without a URL waits for deliveries: %v", err)
	}
	if err := source.CheckAppserviceQueues(t.Context(), bridges); err == nil || !strings.Contains(err.Error(), "caught up") {
		t.Fatalf("dispatcher lag accepted: %v", err)
	}
	if _, err := db.Exec(`UPDATE appservice_stream_position SET stream_ordering=5`); err != nil {
		t.Fatal(err)
	}
	if err := source.CheckAppserviceQueues(t.Context(), bridges); err == nil || !strings.Contains(err.Error(), "1 stranded") {
		t.Fatalf("stranded source deliveries accepted: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO application_services_state VALUES ('bridge','down')`); err != nil {
		t.Fatal(err)
	}
	if err := source.CheckAppserviceQueues(t.Context(), bridges); err == nil || !strings.Contains(err.Error(), "undelivered") {
		t.Fatalf("unacknowledged source deliveries accepted: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM application_services_txns WHERE txn_id=1`); err != nil {
		t.Fatal(err)
	}
	if err := source.CheckAppserviceQueues(t.Context(), bridges); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE application_services_txns`); err != nil {
		t.Fatal(err)
	}
	if err := source.CheckAppserviceQueues(t.Context(), bridges); err == nil {
		t.Fatal("unknown queue state accepted")
	}
}

func TestReplayableLocalRoom(t *testing.T) {
	create := func(federate string) json.RawMessage {
		return json.RawMessage(`{"type":"m.room.create","state_key":"","content":{` + federate + `}}`)
	}
	member := func(user string) json.RawMessage {
		return json.RawMessage(`{"type":"m.room.member","state_key":"` + user + `","content":{"membership":"leave"}}`)
	}
	for _, tc := range []struct {
		name     string
		state    []json.RawMessage
		lossless bool
		want     bool
	}{
		{name: "local only", state: []json.RawMessage{create(`"m.federate":false`), member("@alice:example.org")}, want: true},
		{name: "federated", state: []json.RawMessage{create(``), member("@alice:example.org")}},
		{name: "bridge puppet", state: []json.RawMessage{create(`"m.federate":false`), member("@puppet_bob:example.org")}},
		{name: "bridge bot", state: []json.RawMessage{create(`"m.federate":false`), member("@puppet_bot:example.org")}},
		{name: "lossless", state: []json.RawMessage{create(`"m.federate":false`)}, lossless: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := archive.Create(t.TempDir(), "example.org")
			if err != nil {
				t.Fatal(err)
			}
			b, err := parseBridge([]byte(testBridgeRegistration), nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.WriteRoom(&archive.ArchivedRoom{RoomID: "!local:example.org", State: tc.state}); err != nil {
				t.Fatal(err)
			}
			im := &Importer{Archive: a, RequireLossless: tc.lossless, archivedBridges: []*Bridge{b}}
			if got := im.replayableLocalRoom(t.Context(), &archive.ArchivedRoom{RoomID: "!local:example.org"}); got != tc.want {
				t.Fatalf("replayable = %v", got)
			}
		})
	}
}

func TestBridgePreservationAllowsReplayedLocalRoom(t *testing.T) {
	a, err := archive.Create(t.TempDir(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseBridge([]byte(testBridgeRegistration), nil)
	if err != nil {
		t.Fatal(err)
	}
	im := &Importer{Archive: a, Admin: &ContinuwuityAdmin{bot: "@conduit:example.org"}, Bridges: []*Bridge{b}}
	srv := &archive.Server{BridgeQueuesDrained: true, AppserviceRegistrations: []string{testBridgeRegistration}}
	room := &archive.ArchivedRoom{RoomID: "!local:example.org", Version: "10", State: []json.RawMessage{
		json.RawMessage(`{"type":"m.room.create","state_key":"","content":{"m.federate":false}}`),
	}}
	if err := a.WriteRoomState(room.RoomID, &archive.RoomImportState{NewRoomID: "!replacement:example.org"}); err != nil {
		t.Fatal(err)
	}
	if err := im.CheckBridgePreservation(t.Context(), []*archive.ArchivedRoom{room}, srv, false); err != nil {
		t.Fatalf("replayed local room blocked a rerun: %v", err)
	}
}

func TestLocalRoomSkipsRelayAndBridgeReplayBlock(t *testing.T) {
	a, err := archive.Create(t.TempDir(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseBridge([]byte(testBridgeRegistration), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.WriteRoom(&archive.ArchivedRoom{RoomID: "!local:example.org", Version: "10", State: []json.RawMessage{
		json.RawMessage(`{"type":"m.room.create","state_key":"","content":{"m.federate":false}}`),
	}}); err != nil {
		t.Fatal(err)
	}
	room := &archive.ArchivedRoom{RoomID: "!local:example.org", Version: "10"}
	im := &Importer{Archive: a, Appservice: &Appservice{}, Bridges: []*Bridge{b}, bridgePreservation: true}
	reports, rest := im.RelayRooms(t.Context(), []*archive.ArchivedRoom{room}, nil)
	if len(reports) != 0 || len(rest) != 1 || rest[0] != room {
		t.Fatalf("local room was not handed to replay: reports=%+v rest=%v", reports, rest)
	}
	for _, rep := range im.ReplayRooms(t.Context(), rest) {
		for _, f := range rep.Failures {
			if f.Step == "bridge_preservation" {
				t.Fatalf("bridge preservation blocked a local room: %+v", f)
			}
		}
	}
}
