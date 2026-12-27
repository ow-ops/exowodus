package migrate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strings"

	"exowodus/internal/archive"
	"exowodus/internal/progress"
	"exowodus/internal/relay"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/federation/pdu"
	"maunium.net/go/mautrix/id"
)

const maxBackfillPages = 100000

// Continuwuity asks one backfill server per request, picked from an unordered
// set; in federated rooms it may pick a server without the history.
const maxEmptyBackfillPages = 20

// maxOfferedPages is that limit while the relay still has events to hand over:
// a room can have dozens of other servers, and any of them may be asked.
const maxOfferedPages = 500

// oldestToken precedes every event, so reading back from it always backfills.
// Continuwuity does not backfill from a later token while it holds older events,
// even ones it hides from the reader, such as dummy events.
const oldestToken = "-9223372036854775808"

// RelayRooms has Continuwuity backfill the original rooms from the relay. It
// returns the rooms that cannot be relayed.
func (im *Importer) RelayRooms(ctx context.Context, rooms []*archive.ArchivedRoom, rl *relay.Relay) ([]*RoomReport, []*archive.ArchivedRoom) {
	if im.Appservice == nil {
		return nil, rooms
	}
	if im.rooms == nil {
		im.rooms = map[string]string{}
	}
	if im.roomFailures == nil {
		im.roomFailures = map[string]bool{}
	}
	var reports []*RoomReport
	var rest []*archive.ArchivedRoom
	for i, room := range rooms {
		if ctx.Err() != nil {
			break
		}
		progress.Count(ctx, "Rooms checked for relay", i, len(rooms))
		if im.Archive.IsRoomSkipped(room.RoomID) {
			continue
		}
		if room.ArchiveOnly {
			rep := &RoomReport{RoomID: room.RoomID, ArchiveOnly: true}
			if im.RequireLossless && !im.ArchiveDepartedRooms {
				rep.fail("lossless", room.RoomID, errors.New("archive-only retention does not restore the room"))
			}
			reports = append(reports, rep)
			continue
		}
		if im.replayableLocalRoom(ctx, room) {
			slog.Info("room disables federation; replaying it", "room", room.RoomID)
			rest = append(rest, room)
			continue
		}
		err := rl.AddRoomFile(room.RoomID, room.Version, im.Archive.RoomPDUsPath(room.RoomID))
		if errors.Is(err, fs.ErrNotExist) {
			if im.RequireLossless || im.bridgePreservation || len(im.Bridges) > 0 {
				rep := &RoomReport{RoomID: room.RoomID}
				rep.fail("lossless", room.RoomID, errors.New("original PDUs unavailable; replay refused"))
				reports = append(reports, rep)
				im.roomFailures[room.RoomID] = true
				continue
			}
			rest = append(rest, room)
			continue
		}
		if err != nil {
			if im.RequireLossless || im.bridgePreservation || len(im.Bridges) > 0 {
				rep := &RoomReport{RoomID: room.RoomID}
				rep.fail("lossless", room.RoomID, err)
				reports = append(reports, rep)
				im.roomFailures[room.RoomID] = true
				continue
			}
			slog.Warn("room cannot be relayed, replaying it", "room", room.RoomID, "err", err)
			rest = append(rest, room)
			continue
		}
		rep := &RoomReport{RoomID: room.RoomID, NewRoomID: room.RoomID, KeptRoomID: true}
		reports = append(reports, rep)
		slog.Info("moving room through the relay", "room", room.RoomID)
		if err := im.relayRoom(ctx, room, rl, rep); err != nil {
			rep.fail("relay", room.RoomID, err)
			im.roomFailures[room.RoomID] = true
			continue
		}
		delete(im.roomFailures, room.RoomID)
		im.rooms[room.RoomID] = room.RoomID
	}
	if ctx.Err() == nil {
		progress.Count(ctx, "Rooms checked for relay", len(rooms), len(rooms))
	}
	return reports, rest
}

func (im *Importer) relayRoom(ctx context.Context, room *archive.ArchivedRoom, rl *relay.Relay, rep *RoomReport) error {
	defer rl.RemoveRoom(room.RoomID)
	r, err := im.loadReplay(ctx, room, rep, false)
	if err != nil {
		return err
	}
	rep.NewRoomID, rep.KeptRoomID = room.RoomID, true
	owner, members := r.relayMembers()
	if owner == "" {
		return errors.New("no migrated member is in the room")
	}
	handover := false
	for _, member := range members {
		if r.mapUser(member) != member {
			handover = true
			break
		}
	}
	if !r.st.Done {
		if err := rl.CheckEnter(room.RoomID, owner); err != nil {
			return fmt.Errorf("cannot invite the relay as %s: %w", owner, err)
		}
		if handover {
			if _, err := r.relayHandOverContent(rl, owner, members); err != nil {
				return err
			}
		}
	}
	if err := r.registerGhosts(ctx); err != nil {
		return err
	}
	if r.st.Done {
		r.warnUnverifiable()
		if im.RequireLossless || im.bridgePreservation || len(im.Bridges) > 0 || !r.st.OriginalEvents {
			if err := verifyOriginalRoomEvents(ctx, r.relayReaders(owner, members), room.RoomID, room.Version, r.restorableEvents()); err != nil {
				return err
			}
			r.st.OriginalEvents = true
			return r.save()
		}
		return nil
	}
	joiner := r.mapUser(owner)
	c := r.as(joiner)
	resumed, err := joinedOnDestination(ctx, c, room.RoomID, joiner)
	if err != nil {
		return err
	}
	if !r.st.RelayStarted {
		r.st.RelayStarted = true
		if err := r.save(); err != nil {
			return err
		}
	}
	if resumed {
		// An earlier attempt already admitted the relay's events. Authoring
		// them again would create events the destination never received.
		slog.Info("resuming room already joined on the destination", "room", room.RoomID, "user", joiner)
	} else {
		if err := rl.Enter(room.RoomID, owner); err != nil {
			return err
		}
		if handover {
			if err := r.relayHandOver(rl, owner, members); err != nil {
				return err
			}
		} else {
			slog.Info("using trusted relay for backfill", "room", room.RoomID, "server", rl.Name)
		}
		if err := rl.Announce(ctx, room.RoomID); err != nil {
			slog.Warn("other servers did not accept the relay's events", "room", room.RoomID, "error", err)
		}
		if _, err := c.JoinRoom(ctx, room.RoomID, &mautrix.ReqJoinRoom{Via: []string{rl.Name}}); err != nil {
			return fmt.Errorf("join through the relay: %w", err)
		}
	}
	if err := ensureRelayJoined(ctx, c, room.RoomID, rl); err != nil {
		return err
	}
	r.st.NewRoomID = room.RoomID
	if err := r.save(); err != nil {
		return err
	}

	readers := r.relayReaders(owner, members)
	backfilled, err := backfillRoomEvents(ctx, readers, room.RoomID, im.Archive.RoomEventsIter(room.RoomID), rl)
	// Repeat while passes still restore events.
	for remaining := math.MaxInt; ; {
		var incomplete *incompleteBackfillError
		if !errors.As(err, &incomplete) || len(incomplete.missing) >= remaining {
			break
		}
		remaining = len(incomplete.missing)
		slog.Warn("some events are still missing; reading the room again", "room", room.RoomID, "events", remaining)
		backfilled, err = backfillRoomEvents(ctx, readers, room.RoomID, im.Archive.RoomEventsIter(room.RoomID), rl)
	}
	if err != nil && !im.RequireLossless {
		err = r.acceptUnverifiable(ctx, rl, err)
	}
	if err != nil {
		if rl.Offering(room.RoomID) {
			return fmt.Errorf("backfill: Continuwuity asked other servers instead of the relay; check that %s is in its trusted_servers and retry: %w", rl.Name, err)
		}
		return fmt.Errorf("backfill: %w", err)
	}
	rep.Replayed = backfilled
	if im.RequireLossless || im.bridgePreservation || len(im.Bridges) > 0 {
		if err := verifyOriginalRoomEvents(ctx, readers, room.RoomID, room.Version, r.restorableEvents()); err != nil {
			return err
		}
	}

	before := len(rep.Failures)
	r.owner = joiner
	if err := r.loadJoined(ctx); err != nil {
		return err
	}
	for _, m := range members {
		if newID := r.mapUser(m); !r.joined[newID] {
			if err := r.joinMember(ctx, c, newID); err != nil {
				rep.fail("membership", newID, err)
			}
		}
	}

	if err := failuresError(rep.Failures[before:]); err != nil {
		return err
	}

	if handover {
		if err := removeRelayPower(ctx, r, c, joiner, rl.UserID()); err != nil {
			rep.fail("power_levels", room.RoomID, err)
		}
	}
	if alias, err := decodeContent(r.final[relay.StateKey("m.room.canonical_alias", "")].Content); err == nil {
		r.createAliases(ctx, joiner, alias)
	}
	if room.Public {
		publisher := c
		if im.Admin != nil {
			publisher = im.Admin.client
		}
		if err := publishRoom(ctx, publisher, room.RoomID); err != nil {
			rep.fail("directory", room.RoomID, err)
		}
	}
	if err := failuresError(rep.Failures[before:]); err != nil {
		return err
	}
	// Remove the relay only after history and all room restoration succeeded.
	if r.joined[rl.UserID()] {
		if err := r.removeRelay(ctx, rl, c); err != nil {
			return err
		}
	}
	r.st.Done, r.st.OriginalEvents = true, true
	return r.save()
}

// removeRelay has the relay leave, or else be kicked. A policy server can
// refuse both for good, which must not keep the restored room incomplete.
func (r *replay) removeRelay(ctx context.Context, rl *relay.Relay, c *mautrix.Client) error {
	roomID := id.RoomID(r.room.RoomID)
	left := func() error {
		var member event.MemberEventContent
		if err := c.StateEvent(ctx, roomID, event.StateMember, rl.UserID(), &member); err != nil {
			return fmt.Errorf("verify relay departure: %w", err)
		}
		if member.Membership != event.MembershipLeave {
			return errors.New("relay departure did not update destination membership")
		}
		return nil
	}
	err := rl.Leave(ctx, r.room.RoomID)
	if err == nil {
		err = left()
	}
	if err == nil {
		return nil
	}
	_, kickErr := c.KickUser(ctx, roomID, &mautrix.ReqKickUser{UserID: id.UserID(rl.UserID())})
	if kickErr == nil {
		kickErr = left()
	}
	if kickErr == nil || ctx.Err() != nil {
		return ctx.Err()
	}
	r.rep.Warnings = append(r.rep.Warnings, fmt.Sprintf("room restored, but %s could not leave (%v) or be kicked (%v); kick it later", rl.UserID(), err, kickErr))
	return nil
}

// acceptUnverifiable drops from an incomplete backfill the events the
// destination can never accept, and records them.
func (r *replay) acceptUnverifiable(ctx context.Context, rl *relay.Relay, err error) error {
	var incomplete *incompleteBackfillError
	if !errors.As(err, &incomplete) {
		return err
	}
	lost, lostErr := rl.Unverifiable(ctx, r.room.RoomID, slices.Sorted(maps.Keys(incomplete.missing)))
	if lostErr != nil {
		return fmt.Errorf("%w; check signatures: %w", err, lostErr)
	}
	r.st.Unverifiable = lost
	r.warnUnverifiable()
	for _, eventID := range lost {
		delete(incomplete.missing, eventID)
	}
	if len(incomplete.missing) > 0 {
		return err
	}
	return r.save()
}

func (r *replay) warnUnverifiable() {
	if n := len(r.st.Unverifiable); n > 0 {
		r.rep.Warnings = append(r.rep.Warnings, fmt.Sprintf("%d events were not restored: the keys that signed them are no longer available", n))
	}
}

// restorableEvents returns the archived events without the unverifiable ones.
func (r *replay) restorableEvents() iter.Seq2[json.RawMessage, error] {
	events := r.im.Archive.RoomEventsIter(r.room.RoomID)
	if len(r.st.Unverifiable) == 0 {
		return events
	}
	lost := map[string]bool{}
	for _, eventID := range r.st.Unverifiable {
		lost[eventID] = true
	}
	return func(yield func(json.RawMessage, error) bool) {
		for raw, err := range events {
			if ev, decodeErr := decodeEvent(raw); err == nil && decodeErr == nil && lost[ev.EventID] {
				continue
			}
			if !yield(raw, err) {
				return
			}
		}
	}
}

// roomReader reads a room as an archived user's destination account.
type roomReader struct {
	user   string
	client *mautrix.Client
}

// relayReaders returns the joining member first, then the other migrated members.
func (r *replay) relayReaders(owner string, members []string) []roomReader {
	readers := []roomReader{{owner, r.as(r.mapUser(owner))}}
	for _, m := range members {
		if m != owner {
			readers = append(readers, roomReader{m, r.as(r.mapUser(m))})
		}
	}
	return readers
}

// joinMember restores an archived join, inviting the member first when the
// destination's room state has no membership for it.
func (r *replay) joinMember(ctx context.Context, inviter *mautrix.Client, userID string) error {
	roomID := id.RoomID(r.room.RoomID)
	_, err := r.as(userID).JoinRoomByID(ctx, roomID)
	if !errors.Is(err, mautrix.MForbidden) {
		return err
	}
	if _, inviteErr := inviter.InviteUser(ctx, roomID, &mautrix.ReqInviteUser{UserID: id.UserID(userID)}); inviteErr != nil {
		return fmt.Errorf("%w; invitation by %s: %w", err, inviter.UserID, inviteErr)
	}
	_, err = r.as(userID).JoinRoomByID(ctx, roomID)
	return err
}

// joinedOnDestination reports whether an earlier attempt already joined the room.
func joinedOnDestination(ctx context.Context, c *mautrix.Client, roomID, userID string) (bool, error) {
	var member event.MemberEventContent
	err := c.StateEvent(ctx, id.RoomID(roomID), event.StateMember, userID, &member)
	if errors.Is(err, mautrix.MForbidden) || errors.Is(err, mautrix.MNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check destination membership: %w", err)
	}
	return member.Membership == event.MembershipJoin, nil
}

// checkRelayed reports whether the relay already moved the room, whose history
// a replay would post again. It fails if the relay did not finish.
func (im *Importer) checkRelayed(ctx context.Context, room *archive.ArchivedRoom, rep *RoomReport) (bool, error) {
	st, err := im.Archive.ReadRoomState(room.RoomID)
	if err != nil {
		return false, err
	}
	if st.NewRoomID == "" {
		if !st.RelayStarted || im.Appservice == nil {
			return false, nil
		}
		// The join may have completed without being saved.
		r, err := im.loadReplay(ctx, room, rep, false)
		if err != nil {
			return false, err
		}
		owner, _ := r.relayMembers()
		joiner := r.mapUser(owner)
		joined, err := joinedOnDestination(ctx, r.as(joiner), room.RoomID, joiner)
		if err != nil || !joined {
			return false, err
		}
	} else if st.NewRoomID != room.RoomID || st.Replayed > 0 {
		// A replay saves its position as soon as it has created the room.
		return false, nil
	}
	if !st.Done {
		return false, errors.New("the relay started moving this room; rerun with --relay-name to finish it")
	}
	return true, nil
}

// removeRelayPower edits the destination's current power levels, which may
// include changes made after the relay's archived view.
func removeRelayPower(ctx context.Context, r *replay, c *mautrix.Client, sender, relayUser string) error {
	var raw json.RawMessage
	if err := c.StateEvent(ctx, id.RoomID(r.room.RoomID), event.StatePowerLevels, "", &raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var pl map[string]any
	if err := dec.Decode(&pl); err != nil {
		return err
	}
	users, ok := pl["users"].(map[string]any)
	if _, granted := users[relayUser]; !ok || !granted {
		return nil
	}
	delete(users, relayUser)
	_, err := r.putState(ctx, sender, "m.room.power_levels", "", pl, 0)
	return err
}

func ensureRelayJoined(ctx context.Context, c *mautrix.Client, roomID string, rl *relay.Relay) error {
	var member event.MemberEventContent
	err := c.StateEvent(ctx, id.RoomID(roomID), event.StateMember, rl.UserID(), &member)
	if err == nil && member.Membership == event.MembershipJoin {
		return nil
	}
	if err != nil && !errors.Is(err, mautrix.MNotFound) {
		return fmt.Errorf("check relay membership: %w", err)
	}
	slog.Info("rejoining relay to destination room", "room", roomID, "server", rl.Name)
	if err := rl.Join(ctx, roomID); err != nil {
		if !errors.Is(err, mautrix.MForbidden) {
			return fmt.Errorf("join relay to destination: %w", err)
		}
		if _, err := c.InviteUser(ctx, id.RoomID(roomID), &mautrix.ReqInviteUser{UserID: id.UserID(rl.UserID())}); err != nil {
			return fmt.Errorf("invite relay to destination: %w", err)
		}
		if err := rl.Join(ctx, roomID); err != nil {
			return fmt.Errorf("join invited relay to destination: %w", err)
		}
	}
	if err := c.StateEvent(ctx, id.RoomID(roomID), event.StateMember, rl.UserID(), &member); err != nil {
		return fmt.Errorf("verify relay membership: %w", err)
	}
	if member.Membership != event.MembershipJoin {
		return errors.New("relay join did not update destination membership")
	}
	return nil
}

func verifyOriginalRoom(ctx context.Context, c *mautrix.Client, roomID, version string, events []json.RawMessage) error {
	return verifyOriginalRoomEvents(ctx, []roomReader{{client: c}}, roomID, version, roomEventSequence(events))
}

// originalFingerprints holds an event's fields as exported, and as redacted.
type originalFingerprints struct{ full, redacted [sha256.Size]byte }

func verifyOriginalRoomEvents(ctx context.Context, readers []roomReader, roomID, version string, events iter.Seq2[json.RawMessage, error]) error {
	expected := map[string]originalFingerprints{}
	for raw, err := range events {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		ev, err := decodeEvent(raw)
		if err != nil {
			return err
		}
		if _, duplicate := expected[ev.EventID]; ev.EventID == "" || duplicate {
			return errors.New("missing or duplicate exported event ID")
		}
		if hiddenFromClients(ev) {
			continue
		}
		var want originalFingerprints
		if want.full, err = originalEventFingerprint(raw); err != nil {
			return err
		}
		if want.redacted, err = redactedEventFingerprint(raw, version); err != nil {
			return err
		}
		expected[ev.EventID] = want
	}
	if len(expected) == 0 {
		return errors.New("room has no exported events")
	}
	// Reading on for events that never show up would pull in the room's whole
	// history from other servers.
	if err := forgetIgnored(ctx, readers[:1], roomID, events, expected); err != nil {
		return err
	}
	var mismatch error
	done := func() bool { return mismatch != nil || len(expected) == 0 }
	absent := func(eventID string) bool { _, ok := expected[eventID]; return ok }
	emptied := map[string]emptiedEvent{}
	_, err := readRoom(ctx, readers, roomID, events, nil, absent, func(ev *event.Event) bool {
		want, ok := expected[string(ev.ID)]
		if !ok {
			return done()
		}
		raw, marshalErr := json.Marshal(ev)
		if marshalErr != nil {
			mismatch = marshalErr
			return true
		}
		got, fieldErr := originalEventFingerprint(raw)
		// A checkpoint export omits later redactions that other servers in
		// the room can still deliver.
		accepted := got == want.full || ev.Unsigned.RedactedBecause != nil && got == want.redacted
		if fieldErr != nil {
			mismatch = fmt.Errorf("original event %s differs on the destination", ev.ID)
			return true
		}
		delete(expected, string(ev.ID))
		if !accepted {
			emptied[string(ev.ID)] = emptiedEvent{ev.Content.VeryRaw, got}
			if len(emptied) >= maxEmptiedEvents {
				mismatch = checkEmptiedEvents(events, emptied)
			}
		}
		return done()
	}, done)
	if err != nil {
		return err
	}
	if mismatch != nil {
		return mismatch
	}
	if err := checkEmptiedEvents(events, emptied); err != nil {
		return err
	}
	if err := forgetIgnored(ctx, readers, roomID, events, expected); err != nil {
		return err
	}
	if len(expected) != 0 {
		missing := map[string]bool{}
		for eventID := range expected {
			missing[eventID] = true
		}
		return missingEventsError("original events absent on destination", missing)
	}
	return nil
}

// emptiedEvent is a destination event whose content differs from the archive.
type emptiedEvent struct {
	content     json.RawMessage
	fingerprint [sha256.Size]byte
}

// maxEmptiedEvents bounds the contents held between passes over the archive.
const maxEmptiedEvents = 1000

// checkEmptiedEvents accepts events the source had emptied if the destination
// holds their original content: the other fields match and the content
// reproduces the archived content hash.
func checkEmptiedEvents(events iter.Seq2[json.RawMessage, error], emptied map[string]emptiedEvent) error {
	if len(emptied) == 0 {
		return nil
	}
	for raw, err := range events {
		if err != nil {
			return err
		}
		var archived map[string]json.RawMessage
		if err := json.Unmarshal(raw, &archived); err != nil {
			return err
		}
		var eventID string
		if err := json.Unmarshal(archived["event_id"], &eventID); err != nil {
			return err
		}
		got, ok := emptied[eventID]
		if !ok {
			continue
		}
		restored, err := restoresOriginalContent(archived, got)
		if err != nil {
			return err
		}
		if !restored {
			return fmt.Errorf("original event %s differs on the destination", eventID)
		}
		delete(emptied, eventID)
		if len(emptied) == 0 {
			break
		}
	}
	return nil
}

func restoresOriginalContent(archived map[string]json.RawMessage, got emptiedEvent) (bool, error) {
	archived["content"] = got.content
	candidate, err := json.Marshal(archived)
	if err != nil {
		return false, err
	}
	if fingerprint, err := originalEventFingerprint(candidate); err != nil || fingerprint != got.fingerprint {
		return false, err
	}
	delete(archived, "event_id")
	delete(archived, "unsigned")
	if candidate, err = json.Marshal(archived); err != nil {
		return false, err
	}
	p, err := relay.ParsePDU(candidate)
	if err != nil {
		return false, err
	}
	return p.Hashes != nil && p.VerifyContentHash(), nil
}

// redactedEventFingerprint applies the room version's redaction rules to content.
func redactedEventFingerprint(raw json.RawMessage, version string) ([sha256.Size]byte, error) {
	var event map[string]json.RawMessage
	if err := json.Unmarshal(raw, &event); err != nil {
		return [sha256.Size]byte{}, err
	}
	var typ string
	if err := json.Unmarshal(event["type"], &typ); err != nil {
		return [sha256.Size]byte{}, err
	}
	if content, ok := event["content"]; ok {
		event["content"] = json.RawMessage(pdu.RedactContent(typ, jsontext.Value(content), id.RoomVersion(version)))
	}
	redacted, err := json.Marshal(event)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return originalEventFingerprint(redacted)
}

func originalEventFingerprint(raw json.RawMessage) ([sha256.Size]byte, error) {
	fields, err := originalEventFields(raw)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	normalized, err := json.Marshal(fields)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(normalized), nil
}

// relayHandOver raises the relay's member above the default level so
// Continuwuity backfills from it. On a new server name, the new accounts get
// the old ones' levels.
func (r *replay) relayHandOver(rl *relay.Relay, owner string, members []string) error {
	content, err := r.relayHandOverContent(rl, owner, members)
	if err != nil {
		return err
	}
	roomID := r.room.RoomID
	for _, m := range members {
		if r.mapUser(m) == m {
			continue
		}
		if err := rl.Author(roomID, owner, "m.room.member", r.mapUser(m), map[string]any{"membership": "invite"}); err != nil {
			return err
		}
	}
	return rl.Author(roomID, owner, "m.room.power_levels", "", content)
}

func (r *replay) relayHandOverContent(rl *relay.Relay, owner string, members []string) (map[string]any, error) {
	roomID := r.room.RoomID
	for _, member := range members {
		if r.mapUser(member) == member {
			continue
		}
		if err := rl.CheckAuthor(roomID, owner, "m.room.member", r.mapUser(member), map[string]string{"membership": "invite"}); err != nil {
			return nil, fmt.Errorf("cannot invite migrated member %s: %w", member, err)
		}
	}
	pl := rl.Content(roomID, "m.room.power_levels", "")
	content := maps.Clone(pl)
	if content == nil {
		content = map[string]any{}
	}
	users := map[string]any{}
	if orig, ok := pl["users"].(map[string]any); ok {
		maps.Copy(users, orig)
	}
	if pl == nil && !id.RoomVersion(r.room.Version).PrivilegedRoomCreators() {
		users[r.final[relay.StateKey("m.room.create", "")].Sender] = 100
	}
	creators := r.privilegedCreators()
	for _, m := range members {
		if level, ok := users[m]; ok {
			users[r.mapUser(m)] = level
		} else if creators[m] && r.mapUser(m) != m {
			users[r.mapUser(m)] = creatorPower
		}
	}
	defaultLevel := powerValue(pl["users_default"])
	if defaultLevel >= 1<<53-1 {
		return nil, errors.New("cannot raise the relay above the room's default power level")
	}
	users[rl.UserID()] = defaultLevel + 1
	content["users"] = users
	if err := rl.CheckAuthor(roomID, owner, "m.room.power_levels", "", content); err != nil {
		return nil, fmt.Errorf("no migrated member can authorize relay backfill: %w", err)
	}
	return content, nil
}

// privilegedCreators returns the users whose power comes from the create event
// instead of m.room.power_levels.
func (r *replay) privilegedCreators() map[string]bool {
	creators := map[string]bool{}
	if r.room == nil || !id.RoomVersion(r.room.Version).PrivilegedRoomCreators() {
		return creators
	}
	create := r.final[relay.StateKey("m.room.create", "")]
	creators[create.Sender] = true
	content, _ := decodeContent(create.Content)
	additional, _ := content["additional_creators"].([]any)
	for _, user := range additional {
		if userID, ok := user.(string); ok {
			creators[userID] = true
		}
	}
	return creators
}

// relayMembers returns the most powerful joined local member, and all of them.
func (r *replay) relayMembers() (string, []string) {
	powerEvent, hasPowerLevels := r.final[relay.StateKey("m.room.power_levels", "")]
	pl, _ := decodeContent(powerEvent.Content)
	users, _ := pl["users"].(map[string]any)
	creators := r.privilegedCreators()
	create := r.final[relay.StateKey("m.room.create", "")]
	var owner string
	var ownerLevel int64 = math.MinInt64
	var members []string
	for _, ev := range r.final {
		if ev.Type != "m.room.member" || membership(ev) != "join" || (!r.im.Migrated[*ev.StateKey] && !r.puppets[*ev.StateKey]) {
			continue
		}
		userID := *ev.StateKey
		members = append(members, userID)
		level := powerValue(pl["users_default"])
		if v, ok := users[userID]; ok {
			level = powerValue(v)
		}
		if creators[userID] {
			level = math.MaxInt64
		} else if !hasPowerLevels && userID == create.Sender {
			level = 100
		}
		if owner == "" || level > ownerLevel || level == ownerLevel && userID < owner {
			owner, ownerLevel = userID, level
		}
	}
	return owner, members
}

// relayOffer has the relay hand over the missing events, once per pass, when
// reading back stops turning them up: Continuwuity may have continued from
// another server past the archived history, or skipped a branch.
type relayOffer struct {
	rl      *relay.Relay
	missing map[string]bool
	made    bool
}

// afterPage reports whether the relay still has events to hand over.
func (o *relayOffer) afterPage(roomID string, progress bool) bool {
	if o == nil {
		return false
	}
	if !progress && !o.made {
		o.made = true
		slog.Info("offering missing events through the relay", "room", roomID, "events", len(o.missing))
		o.rl.OfferEvents(roomID, slices.Collect(maps.Keys(o.missing)))
	}
	return o.rl.Offering(roomID)
}

func (o *relayOffer) remaining() int {
	if o == nil {
		return 0
	}
	return len(o.missing)
}

// paginateBack makes Continuwuity backfill until found or the room's start.
// It returns the number of events seen.
func paginateBack(ctx context.Context, c *mautrix.Client, roomID string, found func(*event.Event) bool, retryEmpty bool, offer *relayOffer) (int, bool, error) {
	var total, empty, barren int
	from := ""
	for range maxBackfillPages {
		page, err := c.Messages(ctx, id.RoomID(roomID), from, "", mautrix.DirectionBackward, nil, 500)
		if err != nil {
			return total, false, err
		}
		total += len(page.Chunk)
		before := offer.remaining()
		complete := false
		for _, ev := range page.Chunk {
			complete = found(ev) || complete
		}
		if complete {
			return total, true, nil
		}
		progress := offer.remaining() < before
		offering := offer.afterPage(roomID, progress)
		if len(page.Chunk) == 0 {
			limit := maxEmptyBackfillPages
			if offering {
				limit = maxOfferedPages
			}
			if empty++; !retryEmpty || empty > limit {
				break
			}
			slog.Info("backfill returned no older events; asking again", "room", roomID, "attempt", empty)
			if _, err := c.Messages(ctx, id.RoomID(roomID), oldestToken, "", mautrix.DirectionBackward, nil, 1); err != nil {
				return total, false, err
			}
			continue
		}
		empty = 0
		// Older history from other servers can go on long after the archive's.
		if barren++; progress || offering {
			barren = 0
		}
		if offer != nil && barren > maxEmptyBackfillPages {
			break
		}
		if page.End == "" || page.End == from {
			break
		}
		from = page.End
	}
	return total, false, nil
}

// backfillRoom requires every exported timeline event. The source may never have
// received the start of a room created on another server.
func backfillRoom(ctx context.Context, c *mautrix.Client, roomID string, events []json.RawMessage) (int, error) {
	return backfillRoomEvents(ctx, []roomReader{{client: c}}, roomID, roomEventSequence(events), nil)
}

// readRoom pages back as the first reader, which triggers backfill, then as
// other members who could see the events still missing. It returns the number
// of events the first reader saw.
func readRoom(ctx context.Context, readers []roomReader, roomID string, events iter.Seq2[json.RawMessage, error], offer *relayOffer, missing func(string) bool, found func(*event.Event) bool, done func() bool) (int, error) {
	first := readers[0].client
	seen, _, err := paginateBack(ctx, first, roomID, found, true, offer)
	if err != nil || done() || len(readers) == 1 {
		return seen, err
	}
	members, err := first.JoinedMembers(ctx, id.RoomID(roomID))
	// The first reader may have left since an earlier import attempt.
	left := errors.Is(err, mautrix.MForbidden)
	if err != nil && !left {
		return seen, err
	}
	joined := map[string]*mautrix.Client{}
	for _, r := range readers[1:] {
		if left {
			joined[r.user] = r.client
		} else if _, ok := members.Joined[r.client.UserID]; ok {
			joined[r.user] = r.client
		}
	}
	others, err := readersFor(events, missing, joined)
	if err != nil {
		return seen, err
	}
	for _, c := range others {
		if _, _, err := paginateBack(ctx, c, roomID, found, false, nil); err != nil && !errors.Is(err, mautrix.MForbidden) {
			return seen, err
		}
		if done() {
			break
		}
	}
	return seen, nil
}

// readersFor picks members who could see each missing event under the room's
// history visibility, reusing them for as many events as possible. It prefers
// the sender, who cannot have ignored their own messages.
func readersFor(events iter.Seq2[json.RawMessage, error], missing func(string) bool, readers map[string]*mautrix.Client) ([]*mautrix.Client, error) {
	membershipOf := map[string]string{}
	// Members without a membership event in the timeline joined before it.
	for userID := range readers {
		membershipOf[userID] = "join"
	}
	for raw, err := range events {
		if err != nil {
			return nil, err
		}
		ev, err := decodeEvent(raw)
		if err != nil {
			return nil, err
		}
		delete(membershipOf, memberTarget(ev))
	}
	var visibility string
	sees := func(userID string) bool {
		switch visibility {
		case "shared", "world_readable":
			return true
		case "invited":
			return membershipOf[userID] == "join" || membershipOf[userID] == "invite"
		}
		return membershipOf[userID] == "join"
	}
	users := slices.Sorted(maps.Keys(readers))
	var chosen []string
	for raw, err := range events {
		if err != nil {
			return nil, err
		}
		ev, err := decodeEvent(raw)
		if err != nil {
			return nil, err
		}
		target, change := memberTarget(ev), membership(ev)
		if target != "" && change == "join" {
			membershipOf[target] = change
		}
		if missing(ev.EventID) && !slices.ContainsFunc(chosen, sees) {
			if _, ok := readers[ev.Sender]; ok && sees(ev.Sender) {
				chosen = append(chosen, ev.Sender)
			} else if i := slices.IndexFunc(users, sees); i >= 0 {
				chosen = append(chosen, users[i])
			}
		}
		if target != "" {
			membershipOf[target] = change
		}
		if ev.Type == "m.room.history_visibility" && ev.StateKey != nil {
			content, _ := decodeContent(ev.Content)
			visibility, _ = content["history_visibility"].(string)
		}
	}
	var clients []*mautrix.Client
	for _, userID := range chosen {
		clients = append(clients, readers[userID])
	}
	return clients, nil
}

// forgetIgnored removes from missing the events the destination has but hides
// from a reader who ignores their sender.
func forgetIgnored[V any](ctx context.Context, readers []roomReader, roomID string, events iter.Seq2[json.RawMessage, error], missing map[string]V) error {
	for _, r := range readers {
		if len(missing) == 0 {
			break
		}
		if err := forgetIgnoredBy(ctx, r.client, roomID, events, missing); err != nil {
			return err
		}
	}
	return nil
}

func forgetIgnoredBy[V any](ctx context.Context, c *mautrix.Client, roomID string, events iter.Seq2[json.RawMessage, error], missing map[string]V) error {
	var list struct {
		Users map[string]json.RawMessage `json:"ignored_users"`
	}
	if err := c.GetAccountData(ctx, "m.ignored_user_list", &list); err != nil && !errors.Is(err, mautrix.MNotFound) {
		return fmt.Errorf("read ignored users: %w", err)
	}
	if len(list.Users) == 0 {
		return nil
	}
	for raw, err := range events {
		if err != nil {
			return err
		}
		ev, err := decodeEvent(raw)
		if err != nil {
			return err
		}
		if _, ok := missing[ev.EventID]; !ok {
			continue
		}
		if _, ok := list.Users[ev.Sender]; !ok {
			continue
		}
		_, err = c.Context(ctx, id.RoomID(roomID), id.EventID(ev.EventID), nil, 1)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Continuwuity answers "Event not found." for events it does not have.
		// With its msc4406 experiment the code is UK.TIMEDOUT.MSC4406.SENDER_IGNORED.
		var response mautrix.HTTPError
		if errors.As(err, &response) && response.RespError != nil && (strings.HasSuffix(response.RespError.ErrCode, "SENDER_IGNORED") || strings.HasPrefix(response.RespError.Err, "You have ignored")) {
			delete(missing, ev.EventID)
		}
	}
	return nil
}

func missingEventsError(prefix string, missing map[string]bool) error {
	ids := slices.Sorted(maps.Keys(missing))
	if len(ids) > 5 {
		ids = ids[:5]
	}
	return fmt.Errorf("%s, %d exported events missing (first: %s)", prefix, len(missing), strings.Join(ids, ", "))
}

type incompleteBackfillError struct {
	reachedCreate bool
	missing       map[string]bool
}

func (e *incompleteBackfillError) Error() string {
	return missingEventsError(fmt.Sprintf("incomplete backfill: reached create event: %t", e.reachedCreate), e.missing).Error()
}

func backfillRoomEvents(ctx context.Context, readers []roomReader, roomID string, events iter.Seq2[json.RawMessage, error], rl *relay.Relay) (int, error) {
	missing := map[string]bool{}
	for raw, err := range events {
		if err != nil {
			return 0, err
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		ev, err := decodeEvent(raw)
		if err != nil {
			return 0, err
		}
		if ev.EventID == "" || missing[ev.EventID] {
			return 0, errors.New("missing or duplicate exported event ID")
		}
		if hiddenFromClients(ev) {
			continue
		}
		missing[ev.EventID] = true
	}
	if len(missing) == 0 {
		return 0, errors.New("room has no exported events")
	}
	reachedCreate := false
	done := func() bool { return len(missing) == 0 }
	var offer *relayOffer
	if rl != nil {
		offer = &relayOffer{rl: rl, missing: missing}
	}
	count, err := readRoom(ctx, readers, roomID, events, offer, func(eventID string) bool { return missing[eventID] }, func(ev *event.Event) bool {
		delete(missing, string(ev.ID))
		reachedCreate = reachedCreate || ev.Type == event.StateCreate
		return done()
	}, done)
	if err != nil {
		return count, err
	}
	if err := forgetIgnored(ctx, readers, roomID, events, missing); err != nil {
		return count, err
	}
	if len(missing) > 0 {
		return count, &incompleteBackfillError{reachedCreate: reachedCreate, missing: missing}
	}
	return count, nil
}

func roomEventSequence(events []json.RawMessage) iter.Seq2[json.RawMessage, error] {
	return func(yield func(json.RawMessage, error) bool) {
		for _, raw := range events {
			if !yield(raw, nil) {
				return
			}
		}
	}
}
