//go:build e2e

package migrate

import (
	"context"
	"crypto/rand"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"exowodus/internal/archive"
	"exowodus/internal/mx"
	"exowodus/internal/relay"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/federation"
	"maunium.net/go/mautrix/federation/pdu"
	"maunium.net/go/mautrix/id"
)

// Uses an empty test homeserver with server_name example.org and cadmin/cadmin-password.
func TestTuwunelDummyGapLive(t *testing.T) {
	target := os.Getenv("EXOWODUS_DUMMY_GAP_TARGET")
	if target == "" {
		t.Skip("set EXOWODUS_DUMMY_GAP_TARGET to an isolated Continuwuity instance")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	c := mx.MustNew(target, "")
	login, err := c.Login(ctx, &mautrix.ReqLogin{Type: mautrix.AuthTypePassword, Identifier: mautrix.UserIdentifier{Type: mautrix.IdentifierTypeUser, User: "cadmin"}, Password: "cadmin-password"})
	if err != nil {
		t.Fatal(err)
	}
	c.AccessToken, c.UserID = login.AccessToken, login.UserID
	admin, err := NewContinuwuityAdmin(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	as, err := RegisterAppservice(ctx, admin, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = as.Unregister(context.Background(), admin) })
	if err := as.Register(ctx, "@alice:example.org"); err != nil {
		t.Fatal(err)
	}
	var destinationKeys json.RawMessage
	if _, err := c.MakeRequest(ctx, http.MethodGet, target+"/_matrix/key/v2/server", nil, &destinationKeys); err != nil {
		t.Fatal(err)
	}
	key := federation.GenerateSigningKey()
	key.ID = id.NewKeyID(id.KeyAlgorithmEd25519, rand.Text())
	for _, tc := range []struct {
		name, version string
		prejoined     bool
		relayLeft     bool
		gap           bool
		partial       bool
		hidden        bool
		ignored       bool
		rotated       bool
		replaced      bool
		unreadable    bool
	}{
		{name: "fresh v11", version: "11"},
		{name: "fresh v12", version: "12"},
		{name: "already joined v11", version: "11", prejoined: true},
		{name: "already joined v12", version: "12", prejoined: true},
		{name: "relay left v11", version: "11", prejoined: true, relayLeft: true},
		{name: "relay left v12", version: "12", prejoined: true, relayLeft: true},
		// An earlier attempt backfilled down to the create event but skipped a branch.
		{name: "gap below earliest v11", version: "11", prejoined: true, gap: true},
		{name: "gap below earliest v12", version: "12", prejoined: true, gap: true},
		// The source joined late and has a hole in its history.
		{name: "partial history v11", version: "11", partial: true},
		{name: "partial history v12", version: "12", partial: true},
		// An earlier attempt stopped at events Continuwuity never shows to clients.
		{name: "hidden events v11", version: "11", prejoined: true, hidden: true},
		{name: "hidden events v12", version: "12", prejoined: true, hidden: true},
		// Continuwuity hides messages from users the reader ignores.
		{name: "ignored sender v11", version: "11", ignored: true},
		{name: "ignored sender v12", version: "12", ignored: true},
		// A server that is gone signed an event before replacing its key.
		{name: "rotated key v11", version: "11", rotated: true},
		{name: "rotated key v12", version: "12", rotated: true},
		// It reused the key ID and no copy of the old key is left.
		{name: "replaced key v11", version: "11", rotated: true, replaced: true},
		{name: "replaced key v12", version: "12", rotated: true, replaced: true},
		// Continuwuity rejects key IDs with hyphens.
		{name: "unreadable keys v11", version: "11", rotated: true, unreadable: true},
		{name: "unreadable keys v12", version: "12", rotated: true, unreadable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			version := tc.version
			roomID := fmt.Sprintf("!gap%s%d:example.org", version, time.Now().UnixNano())
			data := &tuwunelRoomMetadata{RoomData: &relay.RoomData{Groups: map[int64]relay.Group{}, BeforeEventGroups: map[string]int64{}}, required: map[string]eventUse{}}
			index := &tuwunelRoomIndex{events: map[string]json.RawMessage{}, timeline: map[string]bool{}}
			state := map[string]string{}
			var auth []id.EventID
			var previous id.EventID
			var merge []id.EventID
			var skipped, hole string
			depth := int64(0)
			sender := id.UserID("@alice:example.org")
			oldKey, newKey := federation.GenerateSigningKey(), federation.GenerateSigningKey()
			oldKey.ID, newKey.ID = "ed25519:old", "ed25519:new"
			if tc.replaced {
				newKey.ID = oldKey.ID
			}
			// Continuwuity remembers keys by server name.
			gone := fmt.Sprintf("gone%d.invalid", time.Now().UnixNano())
			add := func(typ string, stateKey *string, content any) string {
				t.Helper()
				depth++
				raw, _ := json.Marshal(content)
				p := &pdu.PDU{RoomID: id.RoomID(roomID), Sender: sender, Type: typ, StateKey: stateKey, Content: raw, AuthEvents: slices.Clone(auth), PrevEvents: []id.EventID{}, Depth: depth, OriginServerTS: time.Now().UnixMilli()}
				if merge != nil {
					p.PrevEvents, merge = merge, nil
				} else if previous != "" {
					p.PrevEvents = []id.EventID{previous}
				}
				if typ == "m.room.create" && version == "12" {
					p.RoomID = ""
				}
				if err := p.FillContentHash(); err != nil {
					t.Fatal(err)
				}
				eventID, err := p.GetEventID(id.RoomVersion(version))
				if err != nil {
					t.Fatal(err)
				}
				signer := key
				if sender.Homeserver() != "example.org" {
					signer = oldKey
				}
				if err := p.Sign(id.RoomVersion(version), sender.Homeserver(), signer.ID, signer.Priv); err != nil {
					t.Fatal(err)
				}
				if typ == "m.room.create" && version == "12" {
					roomID = "!" + string(eventID)[1:]
					p.RoomID = id.RoomID(roomID)
				}
				encoded, err := jsonv2.Marshal(p)
				if err != nil {
					t.Fatal(err)
				}
				var object map[string]json.RawMessage
				if err := json.Unmarshal(encoded, &object); err != nil {
					t.Fatal(err)
				}
				object["event_id"], _ = json.Marshal(eventID)
				encoded, err = json.Marshal(object)
				if err != nil {
					t.Fatal(err)
				}
				eid := string(eventID)
				data.BeforeEventGroups[eid] = depth
				data.Groups[depth] = relay.Group{State: maps.Clone(state)}
				data.Timeline = append(data.Timeline, eid)
				data.required[eid] |= timelineEvent
				index.timeline[eid], index.events[eid] = true, encoded
				for _, dependency := range auth {
					data.required[string(dependency)] |= authEvent
				}
				if stateKey != nil {
					state[relay.StateKey(typ, *stateKey)] = eid
					data.required[eid] |= stateEvent
				}
				previous = eventID
				return eid
			}
			empty, alice := "", "@alice:example.org"
			create := add("m.room.create", &empty, map[string]any{"room_version": version})
			if version != "12" {
				auth = append(auth, id.EventID(create))
			}
			member := add("m.room.member", &alice, map[string]any{"membership": "join"})
			auth = append(auth, id.EventID(member))
			levels := map[string]int{}
			if version != "12" {
				levels[alice] = 100
			}
			oldPower := add("m.room.power_levels", &empty, map[string]any{"users": levels})
			auth = append(auth, id.EventID(oldPower))
			power := add("m.room.power_levels", &empty, map[string]any{"users": levels})
			auth[len(auth)-1] = id.EventID(power)
			// An auth outlier has a PDU and auth chain but no exported state snapshot.
			delete(index.timeline, oldPower)
			delete(data.BeforeEventGroups, oldPower)
			data.Timeline = slices.DeleteFunc(data.Timeline, func(eid string) bool { return eid == oldPower })
			data.required[oldPower] &^= timelineEvent
			add("m.image", nil, map[string]any{"msgtype": "m.image", "body": "image.png"})
			// More than one Continuwuity backfill page (100 events), with
			// branches that a later event merges, as dummy events do.
			for i := range 250 {
				if i%5 == 4 {
					fork := previous
					left := add("m.room.message", nil, map[string]any{"msgtype": "m.text", "body": fmt.Sprintf("left %d", i)})
					previous = fork
					right := add("m.room.message", nil, map[string]any{"msgtype": "m.text", "body": fmt.Sprintf("right %d", i)})
					if skipped == "" {
						skipped = right
					}
					merge = []id.EventID{id.EventID(left), id.EventID(right)}
				}
				message := add("m.room.message", nil, map[string]any{"msgtype": "m.text", "body": fmt.Sprintf("history %d", i)})
				if i == 100 {
					hole = message
				}
				if (tc.ignored || tc.rotated) && i == 50 {
					bob, aliceAuth := "@bob:example.org", auth
					if tc.rotated {
						bob = "@bob:" + gone
					}
					invite := add("m.room.member", &bob, map[string]any{"membership": "invite"})
					sender, auth = id.UserID(bob), append(slices.Clone(aliceAuth[:len(aliceAuth)-2]), aliceAuth[len(aliceAuth)-1], id.EventID(invite))
					join := add("m.room.member", &bob, map[string]any{"membership": "join"})
					auth[len(auth)-1] = id.EventID(join)
					add("m.room.message", nil, map[string]any{"msgtype": "m.text", "body": "from bob"})
					sender, auth = id.UserID(alice), aliceAuth
				}
				if tc.hidden && i == 100 {
					for range 100 {
						add("org.matrix.dummy_event", nil, map[string]any{})
					}
				}
			}
			add("m.room.message", nil, map[string]any{"msgtype": "m.text", "body": "before gap"})
			dummy := add("org.matrix.dummy_event", nil, map[string]any{})
			// Change a hashed field while retaining the stored event ID.
			var bad map[string]json.RawMessage
			_ = json.Unmarshal(index.events[dummy], &bad)
			bad["depth"] = json.RawMessage(`999`)
			index.events[dummy], _ = json.Marshal(bad)
			last := add("m.room.message", nil, map[string]any{"msgtype": "m.text", "body": "after gap"})
			data.required[last] |= roomHead
			data.Extremities, data.CurrentState = []string{last}, state
			data.dummies = []string{dummy}
			dump := &TuwunelDump{relayRooms: map[string]*tuwunelRoomIndex{roomID: index}}
			omitted, err := dump.omitInvalidDummies(ctx, roomID, version, data)
			if err != nil || len(omitted) != 1 {
				t.Fatalf("omission=%v error=%v", omitted, err)
			}
			a, err := archive.Create(t.TempDir(), "example.org")
			if err != nil {
				t.Fatal(err)
			}
			oldPowerPDU := index.events[oldPower]
			delete(index.events, oldPower)
			keyCache := federation.NewInMemoryCache()
			var originKeys federation.ServerKeyResponse
			if err := json.Unmarshal(keyJSON(t, key, "example.org"), &originKeys); err != nil {
				t.Fatal(err)
			}
			keyCache.StoreKeys(t.Context(), &originKeys)
			remoteAuth := federation.NewServerAuth(nil, keyCache, func(federation.XMatrixAuth) string { return "remote.example" })
			var fetches atomic.Int32
			remote := recoveryClient(t, remoteAuth.AuthenticateMiddleware(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				fetches.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{"pdus": []json.RawMessage{oldPowerPDU}})
			})).ServeHTTP)
			remote.Key = key
			exp := &Exporter{Archive: a, TuwunelDump: dump, authRecovery: &authRecovery{
				client: remote, keys: map[string][]keyDoc{},
				baseKeys: map[string][]json.RawMessage{"example.org": {keyJSON(t, key, "example.org")}},
			}}
			if err := exp.recoverAuth(ctx, roomID, data, oldPower, json.RawMessage(`{"sender":"@bob:remote.example"}`)); err != nil {
				t.Fatal(err)
			}
			if fetches.Load() != 1 {
				t.Fatalf("auth recovery requests = %d", fetches.Load())
			}
			room := &archive.ArchivedRoom{RoomID: roomID, Version: version, OmittedEvents: omitted}
			for _, eid := range []string{create, member, power} {
				room.State = append(room.State, index.events[eid])
			}
			for entry, err := range dump.roomEventsByID(ctx, roomID, slices.Collect(maps.Keys(data.required))) {
				if err != nil {
					t.Fatal(err)
				}
				data.Events = append(data.Events, entry)
			}
			if err := a.WriteRoom(room); err != nil {
				t.Fatal(err)
			}
			timeline := func(yield func(json.RawMessage, error) bool) {
				for raw, err := range dump.checkpointTimeline(ctx, roomID, omitted) {
					if ev, _ := decodeEvent(raw); tc.partial && (ev.EventID == create || ev.EventID == hole) {
						continue
					}
					if !yield(raw, err) {
						return
					}
				}
			}
			if tc.partial {
				data.Events = slices.DeleteFunc(data.Events, func(e relay.EventJSON) bool { return e.EventID == hole })
			}
			if err := a.WriteRoomEventsFrom(roomID, timeline); err != nil {
				t.Fatal(err)
			}
			if err := a.WriteRoomPDUs(roomID, data.RoomData); err != nil {
				t.Fatal(err)
			}
			// Fields and omissions the relay has to keep for the signature to match.
			document := map[string]any{
				"server_name": gone, "valid_until_ts": time.Now().Add(time.Hour).UnixMilli(), "tls_fingerprints": []any{},
				"verify_keys": map[string]any{string(oldKey.ID): map[string]any{"key": oldKey.Pub}},
			}
			if tc.unreadable {
				document["old_verify_keys"] = map[string]any{"ed25519:old-key-1": map[string]any{"key": newKey.Pub, "expired_ts": 1}}
			}
			signature, err := oldKey.SignJSON(document)
			if err != nil {
				t.Fatal(err)
			}
			document["signatures"] = map[string]any{gone: map[string]any{string(oldKey.ID): signature}}
			oldKeys, _ := json.Marshal(document)
			goneKeys := []json.RawMessage{keyJSON(t, newKey, gone), oldKeys}
			if tc.replaced {
				goneKeys = goneKeys[:1]
			}
			rl := relay.New("host.docker.internal:38321", "example.org", key, map[string][]json.RawMessage{
				"example.org": {destinationKeys}, gone: goneKeys,
			})
			if err := rl.Trust(ctx, "example.org", mx.MustNew(target, "")); err != nil {
				t.Fatal(err)
			}
			if err := rl.Start(":38321", "", ""); err != nil {
				t.Fatal(err)
			}
			defer rl.Stop(context.Background())
			if tc.prejoined {
				served := *data.RoomData
				if tc.gap {
					served.Events = slices.DeleteFunc(slices.Clone(served.Events), func(e relay.EventJSON) bool { return e.EventID == skipped })
				}
				if err := rl.AddRoom(roomID, version, served); err != nil {
					t.Fatal(err)
				}
				if err := rl.Enter(roomID, alice); err != nil {
					t.Fatal(err)
				}
				if _, err := as.As(alice).JoinRoom(ctx, roomID, &mautrix.ReqJoinRoom{Via: []string{rl.Name}}); err != nil {
					t.Fatal(err)
				}
				if tc.relayLeft {
					if _, err := as.As(alice).SendStateEvent(ctx, id.RoomID(roomID), event.StateMember, rl.UserID(), map[string]string{"membership": "leave"}); err != nil {
						t.Fatal(err)
					}
				}
				if tc.gap {
					_, err := backfillRoomEvents(ctx, []roomReader{{client: as.As(alice)}}, roomID, a.RoomEventsIter(roomID), nil)
					var incomplete *incompleteBackfillError
					if !errors.As(err, &incomplete) || !incomplete.reachedCreate || len(incomplete.missing) != 1 || !incomplete.missing[skipped] {
						t.Fatalf("earlier attempt did not leave the expected gap: %v", err)
					}
				}
				if tc.hidden {
					from, reachedCreate := "", false
					for {
						page, err := as.As(alice).Messages(ctx, id.RoomID(roomID), from, "", mautrix.DirectionBackward, nil, 100)
						if err != nil {
							t.Fatal(err)
						}
						for _, ev := range page.Chunk {
							reachedCreate = reachedCreate || ev.Type == event.StateCreate
						}
						if len(page.Chunk) == 0 {
							break
						}
						from = page.End
					}
					if reachedCreate {
						t.Fatal("earlier attempt did not stop at the hidden events")
					}
				}
			}
			if tc.ignored {
				if err := as.As(alice).SetAccountData(ctx, "m.ignored_user_list", map[string]any{"ignored_users": map[string]any{"@bob:example.org": map[string]any{}}}); err != nil {
					t.Fatal(err)
				}
			}
			im := &Importer{RequireLossless: !tc.replaced && !tc.unreadable, Archive: a, Dest: c, Admin: admin, Appservice: as, Migrated: map[string]bool{alice: true}}
			reports, rest := im.RelayRooms(ctx, []*archive.ArchivedRoom{room}, rl)
			if len(rest) != 0 || len(reports) != 1 {
				t.Fatalf("reports=%v rest=%v", reports, rest)
			}
			if len(reports[0].Failures) != 0 {
				t.Fatal(reports[0].Failures)
			}
			if tc.replaced || tc.unreadable {
				st, err := a.ReadRoomState(roomID)
				if err != nil || len(st.Unverifiable) != 2 || len(reports[0].Warnings) != 1 {
					t.Fatalf("state=%+v warnings=%v error=%v, want bob's join and message unverifiable", st, reports[0].Warnings, err)
				}
			}
			// A rerun verifies the completed room again.
			if reports, _ := im.RelayRooms(ctx, []*archive.ArchivedRoom{room}, rl); len(reports) != 1 || len(reports[0].Failures) != 0 {
				t.Fatalf("rerun: %v", reports)
			}
			if tc.ignored {
				const absent = "$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
				lost, _ := json.Marshal(map[string]any{"event_id": absent, "type": "m.room.message", "sender": "@bob:example.org", "content": map[string]any{}})
				missing := map[string]bool{absent: true}
				if err := forgetIgnored(ctx, []roomReader{{client: as.As(alice)}}, roomID, roomEventSequence([]json.RawMessage{lost}), missing); err != nil || !missing[absent] {
					t.Fatalf("absent event of an ignored sender accepted: %v", err)
				}
			}
			if _, err := as.As(alice).GetEvent(ctx, id.RoomID(roomID), id.EventID(dummy)); err == nil {
				t.Fatal("omitted dummy was imported")
			}
			t.Logf("verified original messages before and after omitted dummy in room v%s", version)
		})
	}
}
