package relay

import (
	"cmp"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"

	"go.mau.fi/util/jsontime"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/federation"
	"maunium.net/go/mautrix/id"
)

// Ruma includes empty old_verify_keys when verifying signatures.
type keyResponse struct {
	ServerName    string                                  `json:"server_name"`
	VerifyKeys    map[id.KeyID]federation.ServerVerifyKey `json:"verify_keys"`
	OldVerifyKeys map[id.KeyID]federation.OldVerifyKey    `json:"old_verify_keys"`
	ValidUntilTS  jsontime.UnixMilli                      `json:"valid_until_ts"`
	Signatures    map[string]map[id.KeyID]string          `json:"signatures"`
}

func (rl *Relay) keyResponse(server string) (*keyResponse, error) {
	var source *federation.ServerKeyResponse
	var signer *federation.SigningKey
	switch server {
	case rl.Name:
		source, signer = rl.key.GenerateKeyResponse(server, nil), rl.key
	case rl.origin:
		var err error
		source, err = rl.sourceKeys()
		if err != nil {
			return nil, err
		}
		signer = rl.originKey
	default:
		return nil, fmt.Errorf("no signing key for %s", server)
	}
	response := &keyResponse{ServerName: source.ServerName, VerifyKeys: source.VerifyKeys, OldVerifyKeys: source.OldVerifyKeys, ValidUntilTS: source.ValidUntilTS, Signatures: source.Signatures}
	if response.OldVerifyKeys == nil {
		response.OldVerifyKeys = map[id.KeyID]federation.OldVerifyKey{}
	}
	if response.Signatures == nil {
		response.Signatures = map[string]map[id.KeyID]string{}
	}
	sig, err := signer.SignJSON(response)
	if err != nil {
		return nil, err
	}
	response.Signatures[server] = map[id.KeyID]string{signer.ID: sig}
	if server != rl.Name {
		sig, err := rl.key.SignJSON(response)
		if err != nil {
			return nil, err
		}
		response.Signatures[rl.Name] = map[id.KeyID]string{rl.key.ID: sig}
	}
	return response, nil
}

// cachedKeyResponses returns every response the source had cached for a server,
// newest first: a later one may omit the keys that signed older events. Only the
// relay's signature is added, as the server signed the exact JSON.
func (rl *Relay) cachedKeyResponses(server string) ([]any, error) {
	type cached struct {
		validUntil int64
		response   map[string]json.RawMessage
	}
	var found []cached
	for _, raw := range rl.cachedKeys[server] {
		var fields struct {
			ServerName string                       `json:"server_name"`
			ValidUntil int64                        `json:"valid_until_ts"`
			Signatures map[string]map[string]string `json:"signatures"`
		}
		var response map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || json.Unmarshal(raw, &response) != nil || fields.ServerName != server {
			continue
		}
		sig, err := rl.key.SignJSON(response)
		if err != nil {
			return nil, err
		}
		if fields.Signatures == nil {
			fields.Signatures = map[string]map[string]string{}
		}
		fields.Signatures[rl.Name] = map[string]string{string(rl.key.ID): sig}
		if response["signatures"], err = json.Marshal(fields.Signatures); err != nil {
			return nil, err
		}
		found = append(found, cached{fields.ValidUntil, response})
	}
	slices.SortStableFunc(found, func(a, b cached) int { return cmp.Compare(b.validUntil, a.validUntil) })
	responses := make([]any, len(found))
	for i, c := range found {
		responses[i] = c.response
	}
	return responses, nil
}

func (rl *Relay) keyResponses(server string) ([]any, error) {
	if server != rl.Name && server != rl.origin {
		return rl.cachedKeyResponses(server)
	}
	response, err := rl.keyResponse(server)
	if err != nil {
		return nil, err
	}
	return []any{response}, nil
}

func (rl *Relay) serverKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := rl.keyResponse(rl.Name)
	if err != nil {
		mautrix.MUnknown.WithMessage("%v", err).Write(w)
		return
	}
	writeJSON(w, keys)
}

func (rl *Relay) queryKeys(w http.ResponseWriter, r *http.Request) {
	server := r.PathValue("serverName")
	keys, err := rl.keyResponses(server)
	if err == nil && len(keys) == 0 {
		err = fmt.Errorf("no keys for %s", server)
	}
	if err != nil {
		mautrix.MNotFound.WithMessage("%v", err).Write(w)
		return
	}
	writeJSON(w, map[string]any{"server_keys": keys})
}

func (rl *Relay) postKeyResponses(w http.ResponseWriter, r *http.Request) {
	var request federation.ReqQueryKeys
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		mautrix.MBadJSON.WithMessage("%v", err).Write(w)
		return
	}
	keys := []any{}
	for server := range request.ServerKeys {
		responses, err := rl.keyResponses(server)
		if err != nil {
			slog.Warn("could not serve signing keys", "server", server, "error", err)
			continue
		}
		keys = append(keys, responses...)
	}
	writeJSON(w, map[string]any{"server_keys": keys})
}
