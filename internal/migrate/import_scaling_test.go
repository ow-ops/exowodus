package migrate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/federation"
	"maunium.net/go/mautrix/federation/pdu"
	"maunium.net/go/mautrix/id"

	"exowodus/internal/archive"
	"exowodus/internal/mx"
)

func memberEvent(eventID, userID, membership string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"event_id":%q,"type":"m.room.member","sender":%q,"state_key":%q,"content":{"membership":%q}}`, eventID, userID, userID, membership))
}

func visibilityEvent(value string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"event_id":"$visibility","type":"m.room.history_visibility","sender":"@owner:example.org","state_key":"","content":{"history_visibility":%q}}`, value))
}

// readerServer hides the events in hidden from the listed users and records
// who read the room.
func readerServer(t *testing.T, events []json.RawMessage, joined []string, hidden func(user, eventID string) bool) (*httptest.Server, *[]string) {
	t.Helper()
	reads := &[]string{}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/account_data/m.ignored_user_list") {
			mautrix.MNotFound.Write(w)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/joined_members") {
			members := map[string]any{}
			for _, userID := range joined {
				members[userID] = map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"joined": members})
			return
		}
		user := r.URL.Query().Get("user_id")
		*reads = append(*reads, user)
		var chunk []json.RawMessage
		for _, raw := range slices.Backward(events) {
			ev, err := decodeEvent(raw)
			if err != nil {
				t.Error(err)
			}
			if !hidden(user, ev.EventID) {
				chunk = append(chunk, raw)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"chunk": chunk})
	}))
	t.Cleanup(api.Close)
	return api, reads
}

func TestRelayReadsOnlyMembersWhoCanSeeMissingEvents(t *testing.T) {
	const owner, early = "@owner:example.org", "@early:example.org"
	message := json.RawMessage(`{"event_id":"$message","type":"m.room.message","sender":"@early:example.org","content":{"body":"x"}}`)
	for _, tc := range []struct {
		name, visibility string
		lost, earlyLeft  bool
		wantReads        []string
		wantErr          bool
	}{
		{name: "visible to an earlier member", visibility: "joined", wantReads: []string{owner, early}},
		{name: "lost in a restricted room", visibility: "joined", lost: true, wantReads: []string{owner, early}, wantErr: true},
		{name: "lost in a shared room", visibility: "shared", lost: true, wantReads: []string{owner, early}, wantErr: true},
		{name: "nobody left who saw it", visibility: "joined", lost: true, earlyLeft: true, wantReads: []string{owner}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := []json.RawMessage{
				json.RawMessage(`{"event_id":"$create","type":"m.room.create","sender":"@early:example.org","state_key":"","content":{}}`),
				memberEvent("$early", early, "join"), visibilityEvent(tc.visibility), message, memberEvent("$owner", owner, "join"),
			}
			users := []string{owner, early}
			for i := range 200 {
				userID := fmt.Sprintf("@bot%d:example.org", i)
				users = append(users, userID)
				events = append(events, memberEvent(fmt.Sprintf("$bot%d", i), userID, "join"))
			}
			joined := slices.Clone(users)
			if tc.earlyLeft {
				joined = slices.DeleteFunc(joined, func(u string) bool { return u == early })
			}
			api, reads := readerServer(t, events, joined, func(user, eventID string) bool {
				return eventID == "$message" && (tc.lost || user != early)
			})
			var readers []roomReader
			for _, userID := range users {
				readers = append(readers, roomReader{userID, mx.As(mx.MustNew(api.URL, "token"), userID)})
			}
			for name, read := range map[string]func() error{
				"backfill": func() error {
					_, err := backfillRoomEvents(t.Context(), readers, "!room:example.org", roomEventSequence(events), nil)
					return err
				},
				"verify": func() error {
					return verifyOriginalRoomEvents(t.Context(), readers, "!room:example.org", "11", roomEventSequence(events))
				},
			} {
				*reads = nil
				err := read()
				if (err != nil) != tc.wantErr || err != nil && !strings.Contains(err.Error(), "$message") {
					t.Errorf("%s: err = %v", name, err)
				}
				if !slices.Equal(*reads, tc.wantReads) {
					t.Errorf("%s: read as %d users %v, want %v", name, len(*reads), (*reads)[:min(5, len(*reads))], tc.wantReads)
				}
			}
		})
	}
}

func TestReadersCoverSeparateMemberships(t *testing.T) {
	message := func(eventID, sender string) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"event_id":%q,"type":"m.room.message","sender":%q,"content":{}}`, eventID, sender))
	}
	const a, b, c, before = "@a:example.org", "@b:example.org", "@c:example.org", "@before:example.org"
	for _, tc := range []struct {
		name    string
		events  []json.RawMessage
		missing string
		want    []string
	}{
		{"separate stays", []json.RawMessage{visibilityEvent("joined"), memberEvent("$1", a, "join"), message("$m1", a), memberEvent("$2", a, "leave"), memberEvent("$3", b, "join"), message("$m2", "@remote:other.org"), memberEvent("$4", a, "join")}, "$m1 $m2", []string{a, b}},
		{"shared stay", []json.RawMessage{visibilityEvent("joined"), memberEvent("$1", a, "join"), memberEvent("$2", b, "join"), message("$m1", b), message("$m2", a)}, "$m1 $m2", []string{b}},
		{"invited member", []json.RawMessage{visibilityEvent("invited"), memberEvent("$1", c, "invite"), message("$m1", "@remote:other.org"), memberEvent("$2", c, "join")}, "$m1", []string{c}},
		{"invited but joined only", []json.RawMessage{visibilityEvent("joined"), memberEvent("$1", c, "invite"), message("$m1", "@remote:other.org"), memberEvent("$2", c, "join")}, "$m1", nil},
		{"own leave", []json.RawMessage{visibilityEvent("joined"), memberEvent("$1", a, "join"), memberEvent("$m1", a, "leave"), memberEvent("$2", a, "join")}, "$m1", []string{a}},
		{"joined before the timeline", []json.RawMessage{visibilityEvent("joined"), message("$m1", "@remote:other.org")}, "$m1", []string{before}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			users := []string{a, b, c}
			if tc.want != nil && tc.want[0] == before {
				users = []string{before}
			}
			readers := map[string]*mautrix.Client{}
			for _, userID := range users {
				if userID == before || slices.ContainsFunc(tc.events, func(raw json.RawMessage) bool { ev, _ := decodeEvent(raw); return memberTarget(ev) == userID }) {
					readers[userID] = &mautrix.Client{UserID: id.UserID(userID)}
				}
			}
			missing := strings.Fields(tc.missing)
			clients, err := readersFor(roomEventSequence(tc.events), func(eventID string) bool { return slices.Contains(missing, eventID) }, readers)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, client := range clients {
				got = append(got, string(client.UserID))
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("readers = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEmptiedEventsAreCheckedInOnePass(t *testing.T) {
	key := federation.GenerateSigningKey()
	var archived, served []json.RawMessage
	for i := range 50 {
		content := fmt.Sprintf(`{"body":"message %d"}`, i)
		p := &pdu.PDU{RoomID: "!room:example.org", Sender: "@a:example.org", Type: "m.reaction", Content: []byte(content), Depth: int64(i + 1), OriginServerTS: 7, PrevEvents: []id.EventID{"$prev"}, AuthEvents: []id.EventID{"$auth"}}
		if err := p.Sign("11", "example.org", key.ID, key.Priv); err != nil {
			t.Fatal(err)
		}
		eventID, err := p.GetEventID("11")
		if err != nil {
			t.Fatal(err)
		}
		hashes, _ := json.Marshal(p.Hashes)
		archived = append(archived, json.RawMessage(fmt.Sprintf(`{"event_id":%q,"room_id":"!room:example.org","type":"m.reaction","sender":"@a:example.org","origin_server_ts":7,"depth":%d,"prev_events":["$prev"],"auth_events":["$auth"],"hashes":%s,"content":{}}`, eventID, i+1, hashes)))
		served = append(served, json.RawMessage(fmt.Sprintf(`{"event_id":%q,"type":"m.reaction","sender":"@a:example.org","origin_server_ts":7,"content":%s}`, eventID, content)))
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"chunk": served})
	}))
	defer api.Close()
	passes := 0
	var events iter.Seq2[json.RawMessage, error] = func(yield func(json.RawMessage, error) bool) {
		passes++
		roomEventSequence(archived)(yield)
	}
	readers := []roomReader{{client: mx.MustNew(api.URL, "token")}}
	if err := verifyOriginalRoomEvents(t.Context(), readers, "!room:example.org", "11", events); err != nil {
		t.Fatal(err)
	}
	if passes != 2 {
		t.Fatalf("archive read %d times, want 2", passes)
	}
	served[20] = json.RawMessage(strings.Replace(string(served[20]), "message 20", "altered", 1))
	if err := verifyOriginalRoomEvents(t.Context(), readers, "!room:example.org", "11", events); err == nil {
		t.Fatal("altered event accepted")
	}
}

func TestOnlyTheStrongestMemberInvites(t *testing.T) {
	const roomID = "!room:example.org"
	for _, tc := range []struct{ name, version, creator, want string }{
		{"power levels", "11", "@bot3:example.org", "@bot7:example.org"},
		{"privileged creator", "12", "@bot3:example.org", "@bot3:example.org"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var inviters []string
			state := 0
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case strings.HasSuffix(r.URL.Path, "/invite"):
					inviters = append(inviters, r.URL.Query().Get("user_id"))
					w.WriteHeader(http.StatusForbidden)
					_, _ = io.WriteString(w, `{"errcode":"M_FORBIDDEN","error":"cannot invite"}`)
				case strings.Contains(r.URL.Path, "/state/m.room.power_levels"):
					state++
					_, _ = io.WriteString(w, `{"invite":100,"users":{"@bot7:example.org":50}}`)
				case strings.Contains(r.URL.Path, "/state/m.room.create"):
					state++
					fmt.Fprintf(w, `{"type":"m.room.create","state_key":"","sender":%q,"content":{"room_version":%q}}`, tc.creator, tc.version)
				case strings.Contains(r.URL.Path, "/join/"):
					_, _ = io.WriteString(w, `{"room_id":"`+roomID+`"}`)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
				}
			}))
			defer api.Close()
			a, err := archive.Create(t.TempDir(), "example.org")
			if err != nil {
				t.Fatal(err)
			}
			account := func(userID string) destAccount {
				return destAccount{id: userID, client: mx.As(mx.MustNew(api.URL, "token"), userID)}
			}
			im := &Importer{Archive: a, members: map[string][]destAccount{}}
			for i := range 50 {
				im.members[roomID] = append(im.members[roomID], account(fmt.Sprintf("@bot%d:example.org", i)))
			}
			for _, userID := range []string{"@x:example.org", "@y:example.org"} {
				job := &UserJob{User: &archive.User{UserID: userID}, Report: &Report{}, acct: account(userID), state: &archive.ImportState{}}
				if err := im.importRoom(t.Context(), job, archive.Room{RoomID: roomID, Via: []string{"other.org"}}, nil, job.Report); err != nil {
					t.Fatal(err)
				}
			}
			if !slices.Equal(inviters, []string{tc.want, tc.want}) || state != 2 {
				t.Fatalf("invited by %v with %d state requests, want %s once per user", inviters, state, tc.want)
			}
		})
	}
}

func TestGhostsAreRegisteredOncePerImport(t *testing.T) {
	registrations := 0
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		registrations++
		w.Header().Set("Content-Type", "application/json")
		if registrations == 1 {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"errcode":"M_FORBIDDEN","error":"no"}`)
			return
		}
		_, _ = io.WriteString(w, `{"user_id":"@ghost:example.org"}`)
	}))
	defer api.Close()
	im := &Importer{Appservice: &Appservice{client: mx.MustNew(api.URL, "token")}}
	r := &replay{im: im, room: &archive.ArchivedRoom{Ghosts: []string{"@ghost:example.org"}}}
	if err := r.registerGhosts(t.Context()); !errors.Is(err, mautrix.MForbidden) {
		t.Fatalf("err = %v", err)
	}
	for range 3 {
		if err := r.registerGhosts(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if registrations != 2 {
		t.Fatalf("registrations = %d, want a retry after the failure and none after success", registrations)
	}
}
