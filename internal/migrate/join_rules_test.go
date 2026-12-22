package migrate

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"exowodus/internal/archive"
	"exowodus/internal/mx"
)

// joinRuleServer holds one room's join rule. onPut runs once the rule is
// applied and reports whether the client receives the response.
func joinRuleServer(t *testing.T, rule string, onPut func(n int) int) (*httptest.Server, func() string) {
	t.Helper()
	var mu sync.Mutex
	puts := 0
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if !strings.Contains(r.URL.Path, "/state/m.room.join_rules") {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, rule)
			return
		}
		body, _ := io.ReadAll(r.Body)
		puts++
		status := onPut(puts)
		if status != http.StatusForbidden {
			rule = string(body)
		}
		if status == 0 {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"event_id":"$rule","errcode":"M_FORBIDDEN"}`))
	}))
	t.Cleanup(api.Close)
	return api, func() string {
		mu.Lock()
		defer mu.Unlock()
		return rule
	}
}

func TestPublicJoinRuleIsAlwaysRestored(t *testing.T) {
	const roomID, invite = "!room:old.test", `{"join_rule":"invite"}`
	for _, tc := range []struct {
		name     string
		open     int
		cancel   bool
		restore  int
		ran      bool
		final    string
		recorded bool
	}{
		{name: "opened", open: 200, restore: 200, ran: true, final: invite},
		{name: "opening refused", open: 403, restore: 403, final: invite},
		{name: "opening response lost", open: 0, cancel: true, restore: 200, final: invite},
		{name: "restore refused", open: 200, restore: 403, ran: true, final: `{"join_rule":"public"}`, recorded: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			api, rule := joinRuleServer(t, invite, func(n int) int {
				if n == 1 {
					if tc.cancel {
						cancel()
					}
					return tc.open
				}
				return tc.restore
			})
			rules := map[string]json.RawMessage{}
			saves, ran := 0, false
			err := withPublicJoinRule(ctx, mx.MustNew(api.URL, "token"), roomID, rules, func() error { saves++; return nil }, func() error {
				ran = true
				if saves != 1 || string(rules[roomID]) != invite {
					t.Errorf("room opened before its rule was saved: %s", rules[roomID])
				}
				return nil
			})
			if (err == nil) != (tc.open == 200 && tc.restore == 200) || ran != tc.ran {
				t.Fatalf("err=%v ran=%t", err, ran)
			}
			if got := rule(); strings.TrimSpace(got) != tc.final {
				t.Fatalf("rule = %s, want %s", got, tc.final)
			}
			if _, ok := rules[roomID]; ok != tc.recorded {
				t.Fatalf("saved rules = %v", rules)
			}
		})
	}
}

func TestRerunRestoresJoinRules(t *testing.T) {
	const roomID, invite = "!room:old.test", `{"join_rule":"invite"}`
	for _, tc := range []struct{ name, current, want string }{
		{"left public", `{"join_rule":"public"}`, invite},
		{"changed since", `{"join_rule":"knock"}`, `{"join_rule":"knock"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api, rule := joinRuleServer(t, tc.current, func(int) int { return 200 })
			a, err := archive.Create(t.TempDir(), "old.test")
			if err != nil {
				t.Fatal(err)
			}
			u := &archive.User{UserID: "@alice:old.test"}
			if err := a.WriteImportState(u.UserID, &archive.ImportState{JoinRules: map[string]json.RawMessage{roomID: json.RawMessage(invite)}}); err != nil {
				t.Fatal(err)
			}
			state, err := a.ReadImportState(u.UserID)
			if err != nil {
				t.Fatal(err)
			}
			c := mx.MustNew(api.URL, "token")
			job := &UserJob{User: u, Report: &Report{}, acct: destAccount{client: c, id: "@alice:new.test"}, state: state}
			rep, err := (&Importer{Archive: a, Dest: c}).FinishUser(t.Context(), job, &Session{UserID: u.UserID, Client: c})
			if err != nil || len(rep.Failures) != 0 {
				t.Fatalf("err=%v failures=%v", err, rep.Failures)
			}
			if state, err = a.ReadImportState(u.UserID); err != nil || len(state.JoinRules) != 0 {
				t.Fatalf("saved rules = %v, err=%v", state.JoinRules, err)
			}
			if got := strings.TrimSpace(rule()); got != tc.want {
				t.Fatalf("rule = %s, want %s", got, tc.want)
			}
		})
	}
}
