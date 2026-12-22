//go:build e2e

package e2e

import (
	"context"
	"net/http"
	"testing"
	"time"

	"exowodus/internal/mx"
)

func TestMigrateKnock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	src := mx.MustNew(synapseURL, "")
	admin := login(t, ctx, src, "admin")
	for _, u := range []string{"knocker", "knockowner"} {
		must(t, do(ctx, admin, http.MethodPut, "/_synapse/admin/v2/users/@"+u+":synapse", nil, map[string]any{"password": u + "-password"}, nil))
	}
	owner := login(t, ctx, src, "knockowner")
	user := login(t, ctx, src, "knocker")
	room := createRoom(t, ctx, owner, map[string]any{"preset": "private_chat", "initial_state": []map[string]any{{"type": "m.room.join_rules", "state_key": "", "content": map[string]string{"join_rule": "knock"}}}})
	must(t, do(ctx, user, http.MethodPost, urlPath("/_matrix/client/v3/knock", room), nil, map[string]string{"reason": "hi"}, nil))
	exowodus(t, "migrate", "--from", synapseURL, "--from-token", user.AccessToken, "--to", continuURL, "--to-password", "knocker-password", "--registration-token", regToken, "--archive", t.TempDir())
	var knock struct {
		Membership string `json:"membership"`
	}
	must(t, do(ctx, owner, http.MethodGet, urlPath("/_matrix/client/v3/rooms", room, "state", "m.room.member", "@knocker:continuwuity"), nil, nil, &knock))
	if knock.Membership != "knock" {
		t.Fatalf("upstream knock = %q", knock.Membership)
	}
}
