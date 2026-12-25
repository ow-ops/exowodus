package migrate

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"exowodus/internal/archive"
	"exowodus/internal/mx"
)

func TestBridgeMemberAliasUsesMigrationAppservice(t *testing.T) {
	const bot = "@bridge:example.org"
	var token, user string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, user = r.Header.Get("Authorization"), r.URL.Query().Get("user_id")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer api.Close()
	a, err := archive.Create(t.TempDir(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	im := &Importer{Archive: a, Appservice: &Appservice{Bot: "@exodus:example.org", client: mx.MustNew(api.URL, "migration")}}
	r := &replay{im: im, rep: &RoomReport{}, st: &archive.RoomImportState{NewRoomID: "!room:example.org"}, puppets: map[string]bool{bot: true}}
	r.createAliases(t.Context(), bot, map[string]any{"alias": "#test:example.org"})
	if token != "Bearer migration" || user != bot || len(r.rep.Failures) != 0 {
		t.Fatalf("token %q as %q, failures %v", token, user, r.rep.Failures)
	}
}
