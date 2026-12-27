package migrate

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"exowodus/internal/archive"
	"exowodus/internal/mx"
)

func TestSettingsAreAppliedOnce(t *testing.T) {
	sent, fail := 0, false
	set := func() error {
		sent++
		if fail {
			return errors.New("refused")
		}
		return nil
	}
	apply := func(state *archive.ImportState, rep *Report, value string) {
		applyOnce(state, rep, "displayname", "", value, set)
	}

	state, rep := &archive.ImportState{}, &Report{}
	fail = true
	apply(state, rep, "Alice")
	fail = false
	apply(state, rep, "Alice")
	apply(state, rep, "Alice")
	if sent != 2 || len(rep.Failures) != 1 {
		t.Fatalf("sent=%d failures=%v, want one retry", sent, rep.Failures)
	}
	if apply(state, rep, "Alicia"); sent != 3 {
		t.Fatal("new archived value not sent")
	}

	sent = 0
	apply(&archive.ImportState{}, &Report{earlier: &Report{}}, "Alice")
	if sent != 0 {
		t.Fatal("value restored by an earlier version sent again")
	}
	apply(&archive.ImportState{}, &Report{earlier: &Report{Failures: []Failure{{Step: "displayname"}}}}, "Alice")
	if sent != 1 {
		t.Fatal("value an earlier version failed to restore not sent")
	}
}

func TestLoggedOutDeviceStaysLoggedOut(t *testing.T) {
	const user = "@alice:example.org"
	a, err := archive.Create(t.TempDir(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/whoami") {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_TOKEN"}`))
	}))
	defer api.Close()
	secrets := &archive.Secrets{Devices: []string{"PHONE"}, Tokens: []archive.Token{{Token: "original", DeviceID: "PHONE"}}}
	if err := a.WriteSecrets(user, secrets); err != nil {
		t.Fatal(err)
	}
	if err := a.WriteSessions(map[string]archive.Session{"original": {UserID: user, DeviceID: "PHONE", Token: "revoked"}}); err != nil {
		t.Fatal(err)
	}
	state, err := a.ReadImportState(user)
	if err != nil {
		t.Fatal(err)
	}
	state.Devices["PHONE"], state.DeviceTokens["PHONE"] = true, "revoked"
	c := mx.MustNew(api.URL, "as-token")
	im := &Importer{Archive: a, Dest: c, Appservice: &Appservice{client: c}}
	u := &archive.User{UserID: user, Devices: []archive.Device{{ID: "PHONE"}}}
	job := &UserJob{User: u, acct: destAccount{id: user}, state: state, Report: &Report{}}
	for range 2 {
		if err := im.importDevices(t.Context(), job, secrets); err != nil {
			t.Fatal(err)
		}
	}
	sessions, err := a.Sessions()
	if err != nil || len(sessions) != 0 {
		t.Fatalf("sessions=%v error=%v", sessions, err)
	}
	if failures := im.VerifySessions(t.Context(), []*archive.User{u}); len(failures) != 0 {
		t.Fatal(failures)
	}
}

func TestReplayOwnerLeavesLast(t *testing.T) {
	const roomID, owner, other = "!room:example.org", "@alice:example.org", "@bob:example.org"
	var writes []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`[]`))
			return
		}
		writes = append(writes, r.URL.Query().Get("user_id")+" "+r.URL.Path[strings.Index(r.URL.Path, "/state/")+7:])
		_, _ = w.Write([]byte(`{"event_id":"$new"}`))
	}))
	defer api.Close()
	a, err := archive.Create(t.TempDir(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	st, err := a.ReadRoomState(roomID)
	if err != nil {
		t.Fatal(err)
	}
	st.NewRoomID = roomID
	ownerKey, otherKey, empty := owner, other, ""
	leave := roomEvent{Type: "m.room.member", Sender: owner, StateKey: &ownerKey, Content: json.RawMessage(`{"membership":"leave"}`)}
	r := &replay{
		im:   &Importer{Archive: a, Migrated: map[string]bool{owner: true, other: true}, Appservice: &Appservice{Bot: "@exodus:example.org", client: mx.MustNew(api.URL, "token")}},
		room: &archive.ArchivedRoom{RoomID: roomID}, st: st, rep: &RoomReport{}, owner: owner, joined: map[string]bool{owner: true},
		final: map[string]roomEvent{
			"a": leave,
			"b": {Type: "m.room.member", Sender: other, StateKey: &otherKey, Content: json.RawMessage(`{"membership":"join"}`)},
			"c": {Type: "m.room.topic", Sender: owner, StateKey: &empty, Content: json.RawMessage(`{"topic":"restored"}`)},
		},
	}
	if r.replayMember(t.Context(), leave, map[string]any{"membership": "leave"}); len(writes) != 0 {
		t.Fatalf("owner left before the end: %v", writes)
	}
	if err := r.Finalize(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(writes) != 4 || writes[3] != owner+" m.room.member/"+owner || !st.Done {
		t.Fatalf("writes=%v done=%t", writes, st.Done)
	}
}

func TestServerImportNotesWhatCannotBeRestored(t *testing.T) {
	a, err := archive.Create(t.TempDir(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	expired := int64(1000)
	if err := a.WriteServer(&archive.Server{
		RegistrationTokens: []archive.RegistrationToken{{Token: "expired", ExpiryTime: &expired}},
		Reports:            []archive.Report{{Kind: "event", RoomID: "!room:example.org", EventID: "$event", Reporter: "@alice:example.org"}},
	}); err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND","error":"You are not in the room you are reporting."}`))
	}))
	defer api.Close()
	c := mx.MustNew(api.URL, "token")
	im := &Importer{Archive: a, Migrated: map[string]bool{"@alice:example.org": true}, Admin: &ContinuwuityAdmin{client: c, bot: "@conduit:example.org"}, Appservice: &Appservice{client: c, Bot: "@exodus:example.org"}}
	notes, failures := im.ImportServer(t.Context())
	if len(failures) != 0 || !strings.Contains(strings.Join(notes, "\n"), "expired not restored") || !strings.Contains(strings.Join(notes, "\n"), "You are not in the room") {
		t.Fatalf("notes=%q failures=%v", notes, failures)
	}
}
