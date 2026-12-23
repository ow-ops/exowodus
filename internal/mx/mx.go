// Package mx extends mautrix-go.
package mx

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/id"
	"maunium.net/go/mautrix/oauth"

	"exowodus/internal/progress"
)

// mautrix does not define this auth stage.
const authTypeRegistrationToken mautrix.AuthType = "m.login.registration_token"

// New accepts HTTP(S) URLs and unix:///path/to/socket.
func New(baseURL, token string) (*mautrix.Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	var transport http.RoundTripper
	if u.Scheme == "unix" {
		if u.Host != "" || !strings.HasPrefix(u.Path, "/") || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("socket URL must be unix:///absolute/path")
		}
		transport = unixTransport(u.Path)
		baseURL = "http://localhost"
	}
	c, err := mautrix.NewClient(strings.TrimRight(baseURL, "/"), "", token)
	if err != nil {
		return nil, err
	}
	c.Client.Transport = transport
	c.Log = zerolog.Nop()
	c.DefaultHTTPRetries = 5
	c.RequestHook = func(req *http.Request) {
		progress.Request(req)
		slog.DebugContext(req.Context(), "Matrix request", "method", req.Method, "host", req.URL.Host, "path", req.URL.EscapedPath())
	}
	c.ResponseHook = func(req *http.Request, _ *http.Response, _ error, _ time.Duration) { progress.Response(req) }
	return c, nil
}

func unixTransport(path string) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}
	return t
}

// MustNew is New for URLs already validated.
func MustNew(baseURL, token string) *mautrix.Client {
	c, err := New(baseURL, token)
	if err != nil {
		panic(err)
	}
	return c
}

func WithToken(c *mautrix.Client, token string) *mautrix.Client {
	n := MustNew(c.HomeserverURL.String(), token)
	n.SpecVersions = c.SpecVersions
	n.Client.Transport = c.Client.Transport
	return n
}

func As(c *mautrix.Client, userID string) *mautrix.Client {
	n := WithToken(c, c.AccessToken)
	n.UserID = id.UserID(userID)
	n.SetAppServiceUserID = true
	return n
}

func code(err error) string {
	var he mautrix.HTTPError
	if errors.As(err, &he) && he.RespError != nil {
		return he.RespError.ErrCode
	}
	var re mautrix.RespError
	if errors.As(err, &re) {
		return re.ErrCode
	}
	return ""
}

func IsCode(err error, errCode string) bool { return code(err) == errCode }

// Status returns the HTTP status of err, or 0.
func Status(err error) int {
	var he mautrix.HTTPError
	if errors.As(err, &he) && he.Response != nil {
		return he.Response.StatusCode
	}
	return 0
}

func IsStatus(err error, status int) bool { return Status(err) == status }

func uia(body []byte, err error) (*mautrix.RespUserInteractive, bool) {
	if !IsStatus(err, http.StatusUnauthorized) {
		return nil, false
	}
	var r mautrix.RespUserInteractive
	if json.Unmarshal(body, &r) != nil || r.Session == "" {
		return nil, false
	}
	return &r, true
}

// DoWithPassword completes user-interactive auth with the user's password.
func DoWithPassword(ctx context.Context, c *mautrix.Client, method, url string, body map[string]any, userID, password string) error {
	resp, err := c.MakeRequest(ctx, method, url, body, nil)
	state, ok := uia(resp, err)
	if !ok {
		return err
	}
	body["auth"] = map[string]any{
		"type":       mautrix.AuthTypePassword,
		"identifier": mautrix.UserIdentifier{Type: mautrix.IdentifierTypeUser, User: userID},
		"password":   password,
		"session":    state.Session,
	}
	_, err = c.MakeRequest(ctx, method, url, body, nil)
	return err
}

func Login(ctx context.Context, c *mautrix.Client, user, password string) (*mautrix.Client, error) {
	return LoginDevice(ctx, c, user, password, "")
}

func LoginDevice(ctx context.Context, c *mautrix.Client, user, password, deviceID string) (*mautrix.Client, error) {
	resp, err := c.Login(ctx, &mautrix.ReqLogin{
		Type:                     mautrix.AuthTypePassword,
		Identifier:               mautrix.UserIdentifier{Type: mautrix.IdentifierTypeUser, User: user},
		Password:                 password,
		DeviceID:                 id.DeviceID(deviceID),
		InitialDeviceDisplayName: "exowodus",
	})
	if err != nil {
		return nil, err
	}
	n := WithToken(c, resp.AccessToken)
	n.UserID, n.DeviceID = resp.UserID, resp.DeviceID
	return n, nil
}

// LoginOAuth waits for the user to approve the login in a browser. The returned
// client renews its own token.
func LoginOAuth(ctx context.Context, c *mautrix.Client) (*mautrix.Client, error) {
	n := WithToken(c, "")
	// mautrix calls this on every renewal.
	n.SaveNewToken = func(context.Context, string, string, time.Time) error { return nil }
	if _, err := n.OAuthRegisterClient(ctx, &oauth.ClientMetadata{
		ClientName: "exowodus",
		ClientURI:  "https://git.ow-ops.eu/ow-ops/exowodus",
		GrantTypes: []oauth.GrantType{oauth.GrantTypeDeviceCode, oauth.GrantTypeRefreshToken},
	}); err != nil {
		return nil, err
	}
	code, err := n.OAuthGenerateDeviceCode(ctx, oauth.GenerateDeviceCodeParams{
		Scopes: oauth.ScopeList{oauth.ScopeClientAPI, oauth.ScopeDevice(id.DeviceID("EXOWODUS_" + rand.Text()))},
	})
	if err != nil {
		return nil, err
	}
	slog.Info("open this URL to approve the login", "url", code.VerificationURIComplete)
	for {
		_, err := n.OAuthPollDeviceCode(ctx, oauth.PollDeviceCodeParams{DeviceCode: code.DeviceCode, StoreCredentials: true})
		if err == nil {
			return n, nil
		}
		if !errors.Is(err, mautrix.ErrOAuthAuthorizationPending) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

// Register completes the registration token and dummy auth stages.
func Register(ctx context.Context, c *mautrix.Client, username, password, regToken string) (*mautrix.Client, error) {
	return RegisterDevice(ctx, c, username, password, regToken, "")
}

func RegisterDevice(ctx context.Context, c *mautrix.Client, username, password, regToken, deviceID string) (*mautrix.Client, error) {
	req := &mautrix.ReqRegister[any]{Username: username, Password: password, DeviceID: id.DeviceID(deviceID), InitialDeviceDisplayName: "exowodus"}
	for range 4 {
		resp, state, err := c.Register(ctx, req)
		if err == nil && resp != nil {
			n := WithToken(c, resp.AccessToken)
			n.UserID, n.DeviceID = resp.UserID, resp.DeviceID
			return n, nil
		}
		if state == nil {
			if err == nil {
				err = errors.New("no registration response")
			}
			return nil, err
		}
		stage, err := nextStage(state, regToken != "")
		if err != nil {
			return nil, fmt.Errorf("register %s: %w", username, err)
		}
		auth := map[string]any{"type": stage, "session": state.Session}
		if stage == authTypeRegistrationToken {
			auth["token"] = regToken
		}
		req.Auth = auth
	}
	return nil, fmt.Errorf("register %s: too many auth rounds", username)
}

// CheckRegistrationFlow rejects UIAA stages Exowodus cannot complete.
func CheckRegistrationFlow(state *mautrix.RespUserInteractive, haveToken bool) error {
	_, err := nextStage(state, haveToken)
	return err
}

func nextStage(state *mautrix.RespUserInteractive, haveToken bool) (mautrix.AuthType, error) {
	done := map[string]bool{}
	for _, s := range state.Completed {
		done[s] = true
	}
	var offered []string
flows:
	for _, f := range state.Flows {
		var next mautrix.AuthType
		for _, s := range f.Stages {
			if done[string(s)] {
				continue
			}
			switch {
			case s == mautrix.AuthTypeDummy, s == authTypeRegistrationToken && haveToken:
				if next == "" {
					next = s
				}
			default:
				var names []string
				for _, st := range f.Stages {
					names = append(names, string(st))
				}
				offered = append(offered, strings.Join(names, "+"))
				continue flows
			}
		}
		if next != "" {
			return next, nil
		}
	}
	return "", fmt.Errorf("no supported registration flow (offered: %s); pass --registration-token", strings.Join(offered, ", "))
}

const mediaDownloadTimeout = 3 * time.Minute

func Download(ctx context.Context, c *mautrix.Client, mxc, path string) (contentType, filename string, err error) {
	// Use one deadline for all download attempts.
	ctx, cancel := context.WithTimeout(ctx, mediaDownloadTimeout)
	defer cancel()
	uri, err := id.ParseContentURI(mxc)
	if err != nil {
		return "", "", err
	}
	resp, err := c.Download(ctx, uri)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	slog.Info("receiving source media", "mxc", mxc, "size", resp.ContentLength)
	tmp := path + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return "", "", err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	size, err := io.Copy(f, progress.Reader(ctx, resp.Body, resp.ContentLength, "Download"))
	if err != nil {
		f.Close()
		return "", "", err
	}
	if err := f.Close(); err != nil {
		return "", "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", "", err
	}
	slog.Info("received source media", "mxc", mxc, "size", size)
	if _, params, err := mime.ParseMediaType(resp.Header.Get("Content-Disposition")); err == nil {
		filename = params["filename"]
	}
	return resp.Header.Get("Content-Type"), filename, nil
}

func Upload(ctx context.Context, c *mautrix.Client, path, contentType, filename string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	resp, err := c.UploadMedia(ctx, mautrix.ReqUploadMedia{Content: progress.Reader(ctx, f, info.Size(), "Upload"), ContentLength: info.Size(), ContentType: contentType, FileName: filename})
	if err != nil {
		return "", err
	}
	return resp.ContentURI.String(), nil
}

func ServerName(userID string) string { return id.UserID(userID).Homeserver() }

func Localpart(userID string) string {
	local, _, _ := strings.Cut(strings.TrimPrefix(userID, "@"), ":")
	return local
}

// WithServer moves a user ID or room alias to another server name.
func WithServer(identifier, server string) string {
	local, _, _ := strings.Cut(identifier[1:], ":")
	return identifier[:1] + local + ":" + server
}

func ParseMXC(mxc string) (server, mediaID string, err error) {
	uri, err := id.ParseContentURI(mxc)
	if err != nil {
		return "", "", err
	}
	return uri.Homeserver, uri.FileID, nil
}
