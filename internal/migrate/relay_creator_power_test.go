package migrate

import "testing"

// Version 12 creators hold power that m.room.power_levels never lists, so the
// handover must grant it to their new accounts explicitly.
func TestRelayHandoverGrantsCreatorPowerToNewAccount(t *testing.T) {
	const alice, bob = "@alice:example.org", "@bob:example.org"
	const newAlice, newBob = "@alice:new.test", "@bob:new.test"
	for _, tc := range []struct {
		name, creator string
		additional    []string
		powerLevels   map[string]any
	}{
		{"creator", alice, nil, map[string]any{"users": map[string]any{bob: 50}}},
		{"additional creator", "@owner:remote.test", []string{alice}, map[string]any{"users": map[string]any{bob: 50}}},
		{"no power event", alice, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, rl := relayAuthFixture(t, "12", tc.creator, tc.additional, []string{alice, bob}, tc.powerLevels)
			r.im.Appservice.Bot = "@exodus:new.test"
			owner, members := r.relayMembers()
			if err := rl.Enter(r.room.RoomID, owner); err != nil {
				t.Fatal(err)
			}
			if err := r.relayHandOver(rl, owner, members); err != nil {
				t.Fatal(err)
			}
			users := rl.Content(r.room.RoomID, "m.room.power_levels", "")["users"].(map[string]any)
			if got := powerValue(users[newAlice]); got != 150 {
				t.Fatalf("creator's new account has power %d, want 150", got)
			}
			if tc.powerLevels != nil && powerValue(users[newBob]) != 50 {
				t.Fatalf("listed power changed: %v", users)
			}
		})
	}
}
