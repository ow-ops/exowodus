package migrate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"exowodus/internal/archive"
	"maunium.net/go/mautrix/federation"
)

// CheckBridgePreservation runs before registering services or preparing users.
// Original IDs keep each service's external message mappings valid.
func (im *Importer) CheckBridgePreservation(ctx context.Context, rooms []*archive.ArchivedRoom, server *archive.Server, hasRelay bool) error {
	if len(im.Bridges) == 0 && (server == nil || len(server.AppserviceRegistrations) == 0) {
		return nil
	}
	im.bridgePreservation = true
	if im.Admin == nil || im.Admin.ServerName() != im.Archive.Manifest.ServerName {
		return errors.New("appservice migration requires --to-admin-token and the original server name")
	}
	if server == nil || !server.BridgeQueuesDrained {
		return errors.New("source appservice queues were not verified; re-export with source bridge registrations and the matching database after their queues drain")
	}
	for _, b := range im.Bridges {
		found := false
		for _, raw := range server.AppserviceRegistrations {
			found = found || b.MatchesRegistration(raw)
		}
		if !found {
			return fmt.Errorf("appservice %s does not match an exported registration; export it with the source delivery queue checks", b.ID)
		}
	}
	im.archivedBridges = nil
	for _, raw := range server.AppserviceRegistrations {
		b, err := parseBridge([]byte(raw), nil)
		if err != nil {
			return err
		}
		im.archivedBridges = append(im.archivedBridges, b)
	}
	for _, room := range rooms {
		if im.Archive.IsRoomSkipped(room.RoomID) || room.ArchiveOnly || im.replayableLocalRoom(ctx, room) {
			continue
		}
		state, err := im.Archive.ReadRoomState(room.RoomID)
		if err != nil {
			return err
		}
		if state.NewRoomID != "" && state.NewRoomID != room.RoomID {
			return fmt.Errorf("%s: room ID changed during an earlier import; existing bridge mappings cannot be preserved", room.RoomID)
		}
		for old, newID := range state.Events {
			if old != newID {
				return fmt.Errorf("%s: history was already replayed with changed event IDs; preserving bridge mappings requires an original-event import into a fresh destination", room.RoomID)
			}
		}
		if !hasRelay {
			return errors.New("appservice migration requires original event IDs; use --relay-name with exported PDUs and the source signing key; history replay is disabled")
		}
		key, err := im.Archive.SigningKey()
		if err != nil {
			return fmt.Errorf("appservice migration needs the exported source signing key: %w", err)
		}
		if _, err := federation.ParseSynapseKey(strings.TrimSpace(key)); err != nil {
			return fmt.Errorf("source signing key: %w", err)
		}
		if err := im.checkArchivedEventIDs(ctx, room); err != nil {
			return fmt.Errorf("%s: original event preservation required for appservices: %w", room.RoomID, err)
		}
	}
	return nil
}

// replayableLocalRoom reports whether a room that disables federation can be
// replayed: the relay cannot join it, and no bridge depends on its event IDs.
func (im *Importer) replayableLocalRoom(ctx context.Context, room *archive.ArchivedRoom) (ok bool) {
	if im.RequireLossless {
		return false
	}
	if ok, seen := im.localRooms[room.RoomID]; seen {
		return ok
	}
	if im.localRooms == nil {
		im.localRooms = map[string]bool{}
	}
	defer func() { im.localRooms[room.RoomID] = ok }()
	state := im.Archive.RoomStateIter(ctx, room.RoomID)
	if room.State != nil {
		state = roomEventSequence(room.State)
	}
	var members []string
	for raw, err := range state {
		if err != nil {
			return false
		}
		var ev struct {
			Type     string  `json:"type"`
			StateKey *string `json:"state_key"`
			Content  struct {
				Federate *bool `json:"m.federate"`
			} `json:"content"`
		}
		if json.Unmarshal(raw, &ev) != nil || ev.StateKey == nil {
			continue
		}
		switch ev.Type {
		case "m.room.create":
			if ev.Content.Federate == nil || *ev.Content.Federate {
				return false
			}
			ok = true
		case "m.room.member":
			members = append(members, *ev.StateKey)
		}
	}
	for _, b := range append(slices.Clip(im.Bridges), im.archivedBridges...) {
		sender := "@" + b.sender + ":" + im.Archive.Manifest.ServerName
		for _, member := range members {
			if member == sender || b.owns(member) {
				return false
			}
		}
	}
	return ok
}

// CheckAppserviceQueues prevents discarding undelivered source messages as
// already handled history. The bridge stays online until these queues drain.
func (d *SynapseDB) CheckAppserviceQueues(ctx context.Context, bridges []*Bridge) error {
	var position, latest int64
	if err := d.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(stream_ordering),0) FROM appservice_stream_position`).Scan(&position); err != nil {
		return fmt.Errorf("source appservice stream: %w", err)
	}
	if err := d.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(stream_ordering),0) FROM events WHERE stream_ordering > 0`).Scan(&latest); err != nil {
		return fmt.Errorf("source event stream: %w", err)
	}
	// Synapse sends nothing to bridges without a URL, and leaves its position
	// alone when no bridge has one.
	pushes := slices.ContainsFunc(bridges, func(b *Bridge) bool { return b.URL != "" })
	if pushes && position < latest {
		return fmt.Errorf("Synapse has not caught up with pending bridge messages (%d/%d); close public access, let Synapse send the messages to the bridges, then stop the bridges and take a fresh database backup", position, latest)
	}
	for _, b := range bridges {
		var count int
		if err := d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM application_services_txns WHERE as_id=$1 AND COALESCE(event_ids,'') <> '[]'`, b.ID).Scan(&count); err != nil {
			return fmt.Errorf("source appservice queue: %w", err)
		}
		if count == 0 {
			continue
		}
		var state sql.NullString
		err := d.db.QueryRowContext(ctx, `SELECT state FROM application_services_state WHERE as_id=$1`, b.ID).Scan(&state)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("source appservice state: %w", err)
		}
		if state.String == "down" {
			return fmt.Errorf("bridge %s has %d undelivered transactions (message batches); keep it running until it receives them, then stop it and take a fresh database backup", b.ID, count)
		}
		return fmt.Errorf("bridge %s has %d stranded transactions (message batches) that Synapse will not retry; stop Synapse, run UPDATE application_services_state SET state='down' WHERE as_id='%s', start it with the bridge running until they are delivered, then stop the bridge and take a fresh database backup", b.ID, count, b.ID)
	}
	return nil
}
