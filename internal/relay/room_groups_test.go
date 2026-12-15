package relay

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"maps"
	"os"
	"path/filepath"
	"testing"
)

func writeRoomFile(t *testing.T, data RoomData) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pdus.json")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := jsonv2.MarshalWrite(f, data, json.DefaultOptionsV1(), jsontext.WithIndent("  ")); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFileRoomResolvesStateFromDisk(t *testing.T) {
	topic := StateKey("m.room.topic", "")
	name := StateKey("m.room.name", "")
	data := RoomData{
		Events: []EventJSON{
			{EventID: "$first", PDU: json.RawMessage(`{"type":"m.room.topic","state_key":"","content":{"topic":"old"},"prev_events":[]}`)},
			{EventID: "$second", PDU: json.RawMessage(`{"type":"m.room.name","state_key":"","content":{"name":"n"},"prev_events":["$first"]}`)},
			{EventID: "$third", PDU: json.RawMessage(`{"type":"m.room.message","content":{"body":"hi"},"prev_events":["$second"]}`)},
		},
		EventGroups:       map[string]int64{"$first": 1, "$second": 2, "$third": 3},
		BeforeEventGroups: map[string]int64{"$outlier": 2},
		Groups: map[int64]Group{
			1: {State: map[string]string{topic: "$first"}},
			2: {Prev: 1, State: map[string]string{name: "$second"}},
			3: {Prev: 2, Removed: []StateRemoval{{Key: topic, EventID: "$first"}}},
		},
	}
	memory, err := newRoom("!room:example.org", "10", data)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(writeRoomFile(t, data))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	file, err := readRoomFile("!room:example.org", "10", f)
	if err != nil {
		t.Fatal(err)
	}
	if file.groups != nil || len(file.groupSpans) != 3 {
		t.Fatalf("groups loaded into memory: %d spans", len(file.groupSpans))
	}
	if !maps.Equal(file.groupOf, data.EventGroups) || !maps.Equal(file.beforeGroupOf, data.BeforeEventGroups) {
		t.Fatalf("event groups=%v before=%v", file.groupOf, file.beforeGroupOf)
	}
	for _, eventID := range []string{"$first", "$second", "$third"} {
		want, err := memory.stateAfter(eventID)
		if err != nil {
			t.Fatal(err)
		}
		got, err := file.stateAfter(eventID)
		if err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(got, want) {
			t.Fatalf("%s: got %v want %v", eventID, got, want)
		}
	}
	if state, err := file.stateAfter("$third"); err != nil || state[topic] != "" || state[name] != "$second" {
		t.Fatalf("removal not applied: %v %v", state, err)
	}
}

func TestFileRoomWithoutGroups(t *testing.T) {
	data := RoomData{Events: []EventJSON{{EventID: "$first", PDU: json.RawMessage(`{"type":"m.room.message","content":{},"prev_events":[]}`)}}}
	f, err := os.Open(writeRoomFile(t, data))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := readRoomFile("!room:example.org", "10", f)
	if err != nil {
		t.Fatal(err)
	}
	if state, err := r.stateAfter("$first"); err != nil || len(state) != 0 {
		t.Fatalf("state=%v err=%v", state, err)
	}
}
