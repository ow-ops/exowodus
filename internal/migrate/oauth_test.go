package migrate

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"exowodus/internal/archive"
	"exowodus/internal/mx"
)

func TestOAuthLoginRenewsToken(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_matrix/client/v1/auth_metadata":
			fmt.Fprintf(w, `{"registration_endpoint":"%[1]s/register","device_authorization_endpoint":"%[1]s/device","token_endpoint":"%[1]s/token","revocation_endpoint":"%[1]s/revoke"}`, srv.URL)
		case "/register":
			fmt.Fprint(w, `{"client_id":"client"}`)
		case "/device":
			fmt.Fprint(w, `{"device_code":"code"}`)
		case "/token":
			if r.FormValue("refresh_token") == "refresh" {
				fmt.Fprint(w, `{"access_token":"new","expires_in":3600}`)
			} else {
				fmt.Fprint(w, `{"access_token":"old","refresh_token":"refresh","expires_in":1}`)
			}
		case "/_matrix/client/v3/account/whoami":
			if got := r.Header.Get("Authorization"); got != "Bearer new" {
				t.Errorf("authorization = %q", got)
			}
			fmt.Fprint(w, `{"user_id":"@alice:new.test","device_id":"DEVICE"}`)
		}
	}))
	defer srv.Close()
	dest := mx.MustNew(srv.URL, "")
	c, err := mx.LoginOAuth(t.Context(), dest)
	if err != nil {
		t.Fatal(err)
	}
	im := &Importer{Dest: dest, DestToken: c.AccessToken, DestOAuth: c}
	if _, err := im.destSession(t.Context(), &archive.User{UserID: "@alice:old.test"}); err != nil {
		t.Fatal(err)
	}
}
