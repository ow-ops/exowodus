package migrate

import (
	"strings"
	"testing"
)

func TestInviteHelp(t *testing.T) {
	refused := Failure{Step: "join", Target: "!old:x", Error: "M_FORBIDDEN (invite: M_INVALID_PARAM: PDU in partial membership state (index 0) violates the room event format)"}
	other := Failure{Step: "join", Target: "!other:x", Error: "M_FORBIDDEN (invite: M_FORBIDDEN: not allowed)"}
	if help := InviteHelp([]*Report{{Failures: []Failure{other}}}); help != "" {
		t.Fatalf("unrelated failure got help: %q", help)
	}
	help := InviteHelp([]*Report{{DestUserID: "@a:new", Failures: []Failure{other, refused}}})
	if !strings.Contains(help, "@a:new: !old:x\n") || strings.Contains(help, "!other:x") {
		t.Fatalf("help = %q", help)
	}
}
