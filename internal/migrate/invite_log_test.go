package migrate

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"exowodus/internal/archive"
	"exowodus/internal/mx"
)

func TestFailedInviteLogsReason(t *testing.T) {
	const roomID = "!room:old.test"
	for _, rule := range []string{"invite", "public"} {
		t.Run(rule, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			defer slog.SetDefault(previous)
			source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/invite"):
					w.WriteHeader(http.StatusForbidden)
					_, _ = io.WriteString(w, `{"errcode":"M_FORBIDDEN","error":"invite refused by peer"}`)
				case r.Method == http.MethodGet:
					_, _ = io.WriteString(w, `{"join_rule":"`+rule+`"}`)
				default:
					_, _ = io.WriteString(w, `{"event_id":"$rule"}`)
				}
			}))
			defer source.Close()
			joins := 0
			dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				joins++
				if joins == 1 {
					w.WriteHeader(http.StatusForbidden)
					_, _ = io.WriteString(w, `{"errcode":"M_FORBIDDEN","error":"not invited"}`)
					return
				}
				_, _ = io.WriteString(w, `{"room_id":"`+roomID+`"}`)
			}))
			defer dest.Close()
			a, err := archive.Create(t.TempDir(), "old.test")
			if err != nil {
				t.Fatal(err)
			}
			u := &archive.User{UserID: "@alice:old.test"}
			state, err := a.ReadImportState(u.UserID)
			if err != nil {
				t.Fatal(err)
			}
			job := &UserJob{User: u, Report: &Report{}, acct: destAccount{client: mx.MustNew(dest.URL, "token"), id: "@alice:new.test"}, state: state}
			err = (&Importer{Archive: a}).importRoom(t.Context(), job, archive.Room{RoomID: roomID}, &Session{Client: mx.MustNew(source.URL, "token")}, job.Report)
			if err != nil || joins != 2 {
				t.Fatalf("joins = %d, error = %v", joins, err)
			}
			if !strings.Contains(logs.String(), "invite refused by peer") {
				t.Fatalf("invite error missing: %s", &logs)
			}
			if opened := strings.Contains(logs.String(), "opening room temporarily"); opened != (rule == "invite") {
				t.Fatalf("opening logged = %t: %s", opened, &logs)
			}
		})
	}
}
