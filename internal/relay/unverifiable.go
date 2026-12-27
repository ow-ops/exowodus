package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"go.mau.fi/util/jsontime"
	"maunium.net/go/mautrix/federation"
	"maunium.net/go/mautrix/federation/pdu"
	"maunium.net/go/mautrix/id"
)

// Continuwuity ignores this key when it verifies events.
const policyServerKeyID = "ed25519:policy_server"

var errKeyUnknown = errors.New("signing key is unknown")

// Unverifiable returns the given archived events that the destination can never
// accept: the key that signed them, or an event that authorizes them, was
// replaced under the same ID or cannot be obtained.
func (rl *Relay) Unverifiable(ctx context.Context, roomID string, eventIDs []string) ([]string, error) {
	r := rl.room(roomID)
	if r == nil {
		return nil, fmt.Errorf("unknown room %s", roomID)
	}
	events, err := r.authChains(eventIDs)
	if err != nil {
		return nil, err
	}
	query := map[string]map[id.KeyID]federation.QueryKeysCriteria{}
	for _, p := range events {
		for _, server := range rl.foreignSigners(p) {
			for keyID := range p.Signatures[server] {
				if keyID == policyServerKeyID || !validKeyID.MatchString(string(keyID)) {
					continue
				}
				if query[server] == nil {
					query[server] = map[id.KeyID]federation.QueryKeysCriteria{}
				}
				sent := jsontime.UM(time.UnixMilli(p.OriginServerTS))
				if known, ok := query[server][keyID]; !ok || sent.Before(known.MinimumValidUntilTS.Time) {
					query[server][keyID] = federation.QueryKeysCriteria{MinimumValidUntilTS: sent}
				}
			}
		}
	}
	destination := map[string][]*federation.ServerKeyResponse{}
	if len(query) > 0 {
		// The destination answers with the keys it verifies events with.
		queryCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		response, err := rl.sender.QueryKeys(queryCtx, rl.peer, &federation.ReqQueryKeys{ServerKeys: query})
		if err != nil {
			return nil, fmt.Errorf("read the destination's signing keys: %w", err)
		}
		for _, keys := range response.ServerKeys {
			destination[keys.ServerName] = append(destination[keys.ServerName], keys)
		}
	}
	archived := map[string][]*federation.ServerKeyResponse{}
	for server := range query {
		for _, raw := range rl.cachedKeys[server] {
			var keys federation.ServerKeyResponse
			if json.Unmarshal(raw, &keys) == nil && keys.ServerName == server && readableKeys(&keys) {
				archived[server] = append(archived[server], &keys)
			}
		}
	}

	lost := map[string]bool{}
	for eventID, p := range events {
		for _, server := range rl.foreignSigners(p) {
			err := verifyWith(p, r.version, server, destination[server])
			if errors.Is(err, errKeyUnknown) {
				// The relay can still provide a key the destination does not have.
				err = verifyWith(p, r.version, server, archived[server])
			}
			lost[eventID] = lost[eventID] || err != nil
		}
	}
	// Events are refused along with the events that authorize them.
	for changed := true; changed; {
		changed = false
		for eventID, p := range events {
			if !lost[eventID] && slices.ContainsFunc(p.AuthEvents, func(auth id.EventID) bool { return lost[string(auth)] }) {
				lost[eventID], changed = true, true
			}
		}
	}
	return slices.DeleteFunc(slices.Clone(eventIDs), func(eventID string) bool { return !lost[eventID] }), nil
}

var validKeyID = regexp.MustCompile(`^ed25519:[\p{L}\p{N}_]+$`)

// readableKeys is false if any key ID is invalid: Continuwuity then drops the
// whole document.
func readableKeys(keys *federation.ServerKeyResponse) bool {
	for keyID := range keys.VerifyKeys {
		if !validKeyID.MatchString(string(keyID)) {
			return false
		}
	}
	for keyID := range keys.OldVerifyKeys {
		if !validKeyID.MatchString(string(keyID)) {
			return false
		}
	}
	return true
}

// authChains reads the events and everything the archive holds of their auth chains.
func (r *room) authChains(eventIDs []string) (map[string]*pdu.PDU, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	events := map[string]*pdu.PDU{}
	pending := slices.Clone(eventIDs)
	for len(pending) > 0 {
		eventID := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		ev, ok := r.events[eventID]
		if _, read := events[eventID]; read || !ok {
			continue
		}
		raw, err := r.eventJSON(ev)
		if err != nil {
			return nil, err
		}
		p, err := ParsePDU(raw)
		if err != nil {
			return nil, fmt.Errorf("event %s: %w", eventID, err)
		}
		events[eventID] = p
		for _, auth := range p.AuthEvents {
			pending = append(pending, string(auth))
		}
	}
	return events, nil
}

// foreignSigners lists the servers whose signature an event needs, except
// those whose keys the relay or the destination generates.
func (rl *Relay) foreignSigners(p *pdu.PDU) []string {
	servers := []string{p.Sender.Homeserver()}
	if p.Type == "m.room.member" {
		var content struct {
			Membership string    `json:"membership"`
			Authorizer id.UserID `json:"join_authorised_via_users_server"`
		}
		if json.Unmarshal(p.Content, &content) == nil && content.Membership == "join" && content.Authorizer != "" {
			servers = append(servers, content.Authorizer.Homeserver())
		}
	}
	return slices.DeleteFunc(servers, func(server string) bool {
		return server == rl.Name || server == rl.origin || server == rl.peer
	})
}

func verifyWith(p *pdu.PDU, version id.RoomVersion, server string, documents []*federation.ServerKeyResponse) error {
	delete(p.Signatures[server], policyServerKeyID)
	result := errKeyUnknown
	for _, keys := range documents {
		known := false
		err := p.VerifySignature(version, server, func(_ string, keyID id.KeyID, at time.Time) (id.SigningKey, time.Time, error) {
			key, until := keys.VerifyKeys[keyID].Key, keys.ValidUntilTS.Time
			if old, ok := keys.OldVerifyKeys[keyID]; ok && key == "" {
				key, until = old.Key, old.ExpiredTS.Time
			}
			known = known || key != "" && !until.Before(at)
			return key, until, nil
		})
		if err == nil {
			return nil
		}
		if known {
			result = err
		}
	}
	return result
}
