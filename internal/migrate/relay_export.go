package migrate

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"iter"
	"os"
	"strings"

	"maunium.net/go/mautrix/federation"
	"maunium.net/go/mautrix/id"

	"exowodus/internal/relay"
)

type eventIDMismatchError struct {
	calculated, stored, eventType, version string
}

func (e *eventIDMismatchError) Error() string {
	return fmt.Sprintf("calculated event ID %s does not match %s (type %s, room version %s)", e.calculated, e.stored, e.eventType, e.version)
}

func checkEventID(p relay.EventJSON, roomVersion string) error {
	if !relay.SupportsVersion(roomVersion) {
		return fmt.Errorf("unsupported room version %q", roomVersion)
	}
	ev, err := relay.ParsePDU(p.PDU)
	if err != nil {
		return err
	}
	version := id.RoomVersion(roomVersion)
	if ev.Type == "m.room.create" && version.RoomIDIsCreateEventID() {
		if ev.RoomID != "" && string(ev.RoomID) != "!"+strings.TrimPrefix(p.EventID, "$") {
			return fmt.Errorf("create event room ID %s does not match event ID %s", ev.RoomID, p.EventID)
		}
		// Tuwunel stores room_id on v12 create events; the wire format omits it.
		ev.RoomID = ""
	}
	if ev.Type == "m.room.redaction" && !version.RedactsInContent() {
		// The content hash includes redacts, but the reference hash excludes it.
		if err := ev.FillContentHash(); err != nil {
			return err
		}
		ev.Redacts = nil
	}
	eventID, err := relay.EventID(ev, version)
	if err != nil {
		return err
	}
	if string(eventID) != p.EventID {
		return &eventIDMismatchError{string(eventID), p.EventID, ev.Type, roomVersion}
	}
	return nil
}

// writeSynapseRoomPDUs streams the room's events from Synapse into the archive.
// When some event IDs cannot be recomputed, it writes nothing and returns their count.
func (e *Exporter) writeSynapseRoomPDUs(ctx context.Context, roomID, roomVersion string) (int, error) {
	data, err := e.DB.RoomRelayData(ctx, roomID)
	if err != nil {
		return 0, err
	}
	redacted, err := redactedEventIDs(e.Archive.RoomEventsIter(roomID))
	if err != nil {
		return 0, err
	}
	var mismatched int
	errMismatch := errors.New("event IDs could not be recomputed")
	events := func(yield func(relay.EventJSON, error) bool) {
		for p, err := range e.DB.RoomEvents(ctx, roomID) {
			if err == nil && redacted[p.EventID] {
				p.PDU, err = redactPDU(p.PDU, roomVersion)
			}
			if err != nil {
				yield(relay.EventJSON{}, err)
				return
			}
			if checkEventID(p, roomVersion) != nil {
				mismatched++
				continue
			}
			if mismatched == 0 && !yield(p, nil) {
				return
			}
		}
		if mismatched > 0 {
			yield(relay.EventJSON{}, errMismatch)
		}
	}
	groups := synapseEventGroups{ctx: ctx, db: e.DB, roomID: roomID}
	err = e.Archive.WriteRoomPDUs(roomID, synapseRoomExport{RoomData: data, Events: events, EventGroups: groups, Groups: synapseGroups(groups)})
	if errors.Is(err, errMismatch) {
		return mismatched, nil
	}
	return 0, err
}

// redactedEventIDs lists events the API returned redacted. Synapse may not have
// purged them yet; signatures cover the redacted form, so they stay valid.
func redactedEventIDs(events iter.Seq2[json.RawMessage, error]) (map[string]bool, error) {
	redacted := map[string]bool{}
	for raw, err := range events {
		if err != nil {
			return nil, err
		}
		ev, err := decodeEvent(raw)
		if err == nil && len(ev.Unsigned.RedactedBecause) > 0 {
			redacted[ev.EventID] = true
		}
	}
	return redacted, nil
}

func redactPDU(raw json.RawMessage, roomVersion string) (json.RawMessage, error) {
	if !relay.SupportsVersion(roomVersion) {
		return raw, nil
	}
	ev, err := relay.ParsePDU(raw)
	if err != nil {
		return nil, err
	}
	return jsonv2.Marshal(ev.Redact(id.RoomVersion(roomVersion)))
}

// ExportRelayKeys saves the signing key and cached server keys, so the relay
// can vouch for the original events.
func (e *Exporter) ExportRelayKeys(ctx context.Context, signingKeyPath string) error {
	raw, err := os.ReadFile(signingKeyPath)
	if err != nil {
		return err
	}
	if _, err := federation.ParseSynapseKey(strings.TrimSpace(string(raw))); err != nil {
		return fmt.Errorf("%s: %w", signingKeyPath, err)
	}
	if err := e.Archive.WriteSigningKey(string(raw)); err != nil {
		return err
	}
	if e.DB == nil {
		return nil
	}
	keys, err := e.DB.ServerKeys(ctx)
	if err != nil {
		return err
	}
	return e.Archive.WriteServerKeys(keys)
}

func (e *Exporter) ExportTuwunelRelayKeys() error {
	if err := e.TuwunelDump.CheckRelayMaps(); err != nil {
		return err
	}
	key, err := e.TuwunelDump.SigningKey()
	if err != nil {
		return err
	}
	if err := e.Archive.WriteSigningKey(key); err != nil {
		return err
	}
	keys, err := e.TuwunelDump.RelayKeys()
	if err != nil {
		return err
	}
	return e.Archive.WriteServerKeys(keys)
}
