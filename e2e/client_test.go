//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/id"
)

var exowodusBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "exowodus-bin")
	if err != nil {
		panic(err)
	}
	exowodusBin = filepath.Join(dir, "exowodus")
	if out, err := exec.Command("go", "build", "-o", exowodusBin, "..").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build exowodus: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// workDir is the directory ./up.sh keeps the servers' data in.
func workDir(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(".workdir")
	must(t, err)
	return strings.TrimSpace(string(b))
}

// synapseDB copies a running Synapse's database. SQLite's WAL locking does not
// work between the host and Docker's virtual machine on macOS.
func synapseDB(t *testing.T, server string) string {
	t.Helper()
	out, err := exec.Command("docker", "exec", server, "python", "-c",
		"import sqlite3; dst = sqlite3.connect('/data/snapshot.db'); sqlite3.connect('/data/homeserver.db').backup(dst); dst.close()").CombinedOutput()
	if err != nil {
		t.Fatalf("copy the database of %s: %v\n%s", server, err, out)
	}
	return filepath.Join(workDir(t), server, "snapshot.db")
}

// closeRoom sends the tombstone of a room upgrade, which version 12 rooms only
// allow above the usual admin level.
func closeRoom(t *testing.T, ctx context.Context, c *mautrix.Client, room string) {
	t.Helper()
	must(t, do(ctx, c, http.MethodPut, urlPath("/_matrix/client/v3/rooms", room, "state", "m.room.tombstone"), nil,
		map[string]string{"body": "upgraded", "replacement_room": "!new:example.org"}, nil))
}

// do sends a raw request to path, relative to the homeserver.
func do(ctx context.Context, c *mautrix.Client, method, path string, query url.Values, in, out any) error {
	q := url.Values{}
	maps.Copy(q, query)
	if c.SetAppServiceUserID {
		q.Set("user_id", string(c.UserID))
	}
	u := strings.TrimRight(c.HomeserverURL.String(), "/") + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	_, err := c.MakeRequest(ctx, method, u, in, out)
	return err
}

func joinedRooms(t *testing.T, ctx context.Context, c *mautrix.Client) []string {
	t.Helper()
	resp, err := c.JoinedRooms(ctx)
	must(t, err)
	var rooms []string
	for _, r := range resp.JoinedRooms {
		rooms = append(rooms, string(r))
	}
	return rooms
}

func resolveAlias(t *testing.T, ctx context.Context, c *mautrix.Client, alias string) string {
	t.Helper()
	resp, err := c.ResolveAlias(ctx, id.RoomAlias(alias))
	must(t, err)
	return string(resp.RoomID)
}

// urlPath appends each escaped segment to the raw prefix.
func urlPath(prefix string, segments ...string) string {
	var b strings.Builder
	b.WriteString(prefix)
	for _, s := range segments {
		b.WriteByte('/')
		b.WriteString(url.PathEscape(s))
	}
	return b.String()
}
