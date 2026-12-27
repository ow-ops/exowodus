package migrate

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"exowodus/internal/archive"
	"exowodus/internal/mx"
)

func adminReplying(t *testing.T, reply string) (*ContinuwuityAdmin, *int) {
	t.Helper()
	commands := 0
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPut {
			commands++
			_, _ = w.Write([]byte(`{"event_id":"$command"}`))
			return
		}
		body, _ := json.Marshal(reply)
		fmt.Fprintf(w, `{"chunk":[{"type":"m.room.message","sender":"@conduit:example.org","content":{"msgtype":"m.notice","body":%s,"m.relates_to":{"m.in_reply_to":{"event_id":"$command"}}}}]}`, body)
	}))
	t.Cleanup(api.Close)
	return &ContinuwuityAdmin{client: mx.MustNew(api.URL, "admin"), room: "!admins:example.org", bot: "@conduit:example.org"}, &commands
}

func TestAdminCommandRejections(t *testing.T) {
	for _, tc := range []struct {
		name, reply string
		ok          bool
	}{
		{"success", "User @alice:example.org has been suspended.", true},
		{"command error", "Command failed with error:\n```\nAdmin users cannot be suspended.\n```", false},
		{"usage error", "error: unexpected argument 'x' found\n\nUsage: admin users suspend <USER_ID>", false},
		{"panic", "Panic occurred while processing command:\n```\nboom\n```", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			admin, _ := adminReplying(t, tc.reply)
			a, err := archive.Create(t.TempDir(), "example.org")
			if err != nil {
				t.Fatal(err)
			}
			u := &archive.User{UserID: "@alice:example.org", Suspended: true}
			if err := a.WriteImportState(u.UserID, &archive.ImportState{DestUserID: u.UserID}); err != nil {
				t.Fatal(err)
			}
			failures := (&Importer{Archive: a, Admin: admin}).ApplyStatus(t.Context(), []*archive.User{u})
			state, err := a.ReadImportState(u.UserID)
			if err != nil {
				t.Fatal(err)
			}
			if state.Status != tc.ok || (len(failures) == 0) != tc.ok {
				t.Fatalf("status saved = %t, failures = %v", state.Status, failures)
			}
		})
	}
}

func TestBridgeQueueTooLargeForText(t *testing.T) {
	const file = `{"event_id":"$file","type":"m.room.message","sender":"@conduit:example.org","content":{"msgtype":"m.file","body":"Output was too large to send as text.","filename":"output.md","url":"mxc://example.org/output"}}`
	const command = `{"event_id":"$command","type":"m.room.message","sender":"@admin:example.org","content":{"msgtype":"m.text","body":"!admin"}}`
	const empty = `{"event_id":"$reply","type":"m.room.message","sender":"@conduit:example.org","content":{"msgtype":"m.notice","body":"Query completed:\n\n` + "```rs\\n[]\\n```" + `","m.relates_to":{"m.in_reply_to":{"event_id":"$command"}}}}`
	for name, tc := range map[string]struct {
		first   string
		pending bool
	}{
		"file reply":               {file + "," + command, true},
		"file of an older command": {command + "," + file, false},
	} {
		t.Run(name, func(t *testing.T) {
			chunk := tc.first
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodPut {
					_, _ = w.Write([]byte(`{"event_id":"$command"}`))
					return
				}
				fmt.Fprintf(w, `{"chunk":[%s]}`, chunk)
				chunk = empty
			}))
			defer api.Close()
			admin := &ContinuwuityAdmin{client: mx.MustNew(api.URL, "admin"), room: "!admins:example.org", bot: "@conduit:example.org"}
			pending, err := (&Bridge{ID: "bridge"}).DeliveriesPending(t.Context(), admin)
			if err != nil || pending != tc.pending {
				t.Fatalf("pending=%t error=%v", pending, err)
			}
		})
	}
}

func TestLinkSSORejectsUnsafeSubjects(t *testing.T) {
	for _, subject := range []string{"Alice Smith", "alice\nsmith", "--help", ""} {
		t.Run(subject, func(t *testing.T) {
			admin, commands := adminReplying(t, "Subject linked.")
			a, err := archive.Create(t.TempDir(), "example.org")
			if err != nil {
				t.Fatal(err)
			}
			u := &archive.User{UserID: "@alice:example.org", ExternalIDs: []archive.ExternalID{{AuthProvider: "saml", ExternalID: subject}}}
			if err := a.WriteUser(u); err != nil {
				t.Fatal(err)
			}
			if err := a.WriteImportState(u.UserID, &archive.ImportState{DestUserID: u.UserID}); err != nil {
				t.Fatal(err)
			}
			linked, failures := LinkSSO(t.Context(), a, admin)
			state, err := a.ReadImportState(u.UserID)
			if err != nil {
				t.Fatal(err)
			}
			if linked != 0 || len(failures) != 1 || !strings.Contains(failures[0].Error, "admin command") || state.SSO || *commands != 0 {
				t.Fatalf("linked=%d failures=%v sso=%t commands=%d", linked, failures, state.SSO, *commands)
			}
		})
	}
}
