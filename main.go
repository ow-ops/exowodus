// Command exowodus migrates Matrix accounts to Continuwuity.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/federation"

	"exowodus/internal/archive"
	"exowodus/internal/migrate"
	"exowodus/internal/mx"
	"exowodus/internal/progress"
	"exowodus/internal/proxy"
	"exowodus/internal/relay"
)

const impersonationTTL = 24 * time.Hour

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := newRootCmd().ExecuteContext(ctx)
	stop()
	if err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var verbose bool
	var progressMode string
	root := &cobra.Command{
		Use:   "exowodus",
		Short: "Migrate Matrix accounts from Synapse or Tuwunel to Continuwuity",
		Long: `exowodus copies accounts, profiles, media, account data, push rules and room
memberships from Synapse or Tuwunel (or any homeserver, such as matrix.org,
through the client API) to a Continuwuity homeserver.

Moving to a new server name, with the source still online:
  exowodus migrate --from https://matrix.org --from-token ... --to https://new.example --registration-token ...

Replacing Synapse on the same server name:
  exowodus export --from https://example.com --from-admin-token ... --all-users
  (stop Synapse, start Continuwuity on the same server name)
  exowodus import --to https://example.com --registration-token ...`,
		SilenceUsage: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if progressMode != "auto" && progressMode != "plain" && progressMode != "tty" {
				return errors.New("--progress must be auto, plain or tty")
			}
			level := slog.LevelInfo
			if verbose {
				level = slog.LevelDebug
			}
			slog.SetDefault(slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), &slog.HandlerOptions{Level: level})))
			return nil
		},
	}
	root.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "enable debug logging")
	root.PersistentFlags().StringVar(&progressMode, "progress", "auto", "progress display: auto, plain or tty")
	root.AddCommand(newExportCmd(), newImportCmd(), newMigrateCmd(), newProxyCmd(), newLinkSSOCmd(), newRestoreSigningKeyCmd(), newRestoreMediaCmd(), newRestoreSessionsCmd(), newRefreshMASSessionsCmd(), newFinishCmd(), newResetImportCmd(), newRepairTuwunelAccountsCmd(), newRecoverLoginCmd(), newRepairBridgeCmd(), newRecoverBridgeAccountsCmd())
	styleCommands(root, &progressMode, &verbose)
	return root
}

type sourceFlags struct {
	bridges, skipAppservices                   []string
	requireLossless                            bool
	kind, tuwunelDump, serverUser              string
	url, token, user, password, adminToken, db string
	signingKey                                 string
	masURL, masToken, masDB                    string
	masClientID, masClientSecret               string
	users                                      []string
	allUsers, skipMissingMedia                 bool
	historyAtCheckpoint                        bool
}

func (f *sourceFlags) register(cmd *cobra.Command) {
	fs := cmd.Flags()
	fs.StringSliceVar(&f.bridges, "from-appservice-registration", nil, "source bridge registration YAML, to preserve bot accounts and devices (repeatable)")
	fs.StringSliceVar(&f.skipAppservices, "skip-appservice", nil, "appservice ID whose accounts are left out of the export (repeatable)")
	fs.StringVar(&f.url, "from", "", "source homeserver client API URL")
	fs.StringVar(&f.kind, "from-type", "synapse", "source server type: synapse or tuwunel")
	fs.StringVar(&f.tuwunelDump, "tuwunel-dump", "", "directory of offline Tuwunel RocksDB hex scans, to keep passwords and sessions")
	fs.StringVar(&f.serverUser, "tuwunel-server-user", "conduit", "Tuwunel server bot localpart, excluded from bulk migration")
	fs.BoolVar(&f.requireLossless, "require-lossless", false, "require original messages and login data (mandatory for whole-server Tuwunel export)")
	envVar(fs, &f.token, "from-token", "FROM_TOKEN", "source access token of the user to migrate [$EXOWODUS_FROM_TOKEN]")
	fs.StringVar(&f.user, "from-user", "", "source user to log in as (with --from-password)")
	envVar(fs, &f.password, "from-password", "FROM_PASSWORD", "source password [$EXOWODUS_FROM_PASSWORD]")
	envVar(fs, &f.adminToken, "from-admin-token", "FROM_ADMIN_TOKEN", "source admin access token, to migrate several users [$EXOWODUS_FROM_ADMIN_TOKEN]")
	fs.StringSliceVar(&f.users, "users", nil, "user IDs to migrate (with --from-admin-token)")
	fs.BoolVar(&f.allUsers, "all-users", false, "migrate every local account (with --from-admin-token)")
	fs.BoolVar(&f.skipMissingMedia, "skip-missing-media", false, "continue when source media returns HTTP 404")
	fs.BoolVar(&f.historyAtCheckpoint, "history-at-checkpoint", false, "export Tuwunel room history and state from the dump, omitting later changes")
	fs.StringVar(&f.masURL, "from-mas-url", "", "Matrix Authentication Service URL, when Synapse delegates authentication to it")
	envVar(fs, &f.masToken, "from-mas-token", "FROM_MAS_TOKEN", "MAS admin API token (urn:mas:admin scope) [$EXOWODUS_FROM_MAS_TOKEN]")
	envVar(fs, &f.masClientID, "from-mas-client-id", "FROM_MAS_CLIENT_ID", "MAS OAuth client ID for automatic admin token renewal [$EXOWODUS_FROM_MAS_CLIENT_ID]")
	envVar(fs, &f.masClientSecret, "from-mas-client-secret", "FROM_MAS_CLIENT_SECRET", "MAS OAuth client secret [$EXOWODUS_FROM_MAS_CLIENT_SECRET]")
	envVar(fs, &f.masDB, "mas-db", "MAS_DB", "MAS database (postgres:// DSN), to keep passwords and legacy client sessions [$EXOWODUS_MAS_DB]")
	envVar(fs, &f.db, "synapse-db", "SYNAPSE_DB", "Synapse database (postgres:// DSN or SQLite path), to keep passwords and client sessions [$EXOWODUS_SYNAPSE_DB]")
	_ = cmd.MarkFlagRequired("from")
	cmd.MarkFlagsMutuallyExclusive("from-token", "from-user", "from-admin-token")
	cmd.MarkFlagsMutuallyExclusive("users", "all-users")
}

type source struct {
	bridges                    []*migrate.Bridge
	dump                       *migrate.TuwunelDump
	allUsers, skipMissingMedia bool
	historyAtCheckpoint        bool
	db                         *migrate.SynapseDB
	mas                        *migrate.MAS
	masDB                      *migrate.MASDB
	serverName                 string
	admin                      *mautrix.Client
	adminID                    string
	users                      []migrate.SynapseUser
	jobs                       int
	// deactivated accounts cannot be logged into and are exported apart.
	deactivated []migrate.SynapseUser
	single      *migrate.Session
}

func (f *sourceFlags) preservationDefault() {
	if f.kind == "tuwunel" && f.allUsers {
		f.requireLossless = true
	}
}

func (f *sourceFlags) open(ctx context.Context) (*source, error) {
	f.preservationDefault()
	if len(f.bridges) > 0 && (f.kind != "synapse" || f.adminToken == "") {
		return nil, errors.New("--from-appservice-registration requires a Synapse source and --from-admin-token")
	}
	if len(f.bridges) > 0 && !f.allUsers {
		return nil, errors.New("moving appservices requires --all-users so their rooms and accounts are included")
	}
	if (f.masClientID == "") != (f.masClientSecret == "") {
		return nil, errors.New("--from-mas-client-id and --from-mas-client-secret must be supplied together")
	}
	if f.masClientID != "" && f.masURL == "" {
		return nil, errors.New("MAS client credentials require --from-mas-url")
	}
	if f.historyAtCheckpoint && (f.kind != "tuwunel" || !f.allUsers || f.tuwunelDump == "") {
		return nil, errors.New("--history-at-checkpoint requires --from-type tuwunel --all-users --tuwunel-dump")
	}
	if f.requireLossless && (f.kind != "tuwunel" || !f.allUsers || f.adminToken == "" || f.tuwunelDump == "" || f.skipMissingMedia || f.masURL != "" || f.masDB != "") {
		return nil, errors.New("preservation requires a full native Tuwunel export: --all-users --from-admin-token --tuwunel-dump; omit --skip-missing-media and MAS options")
	}
	if f.kind != "synapse" && f.kind != "tuwunel" {
		return nil, errors.New("--from-type must be synapse or tuwunel")
	}
	if f.kind == "tuwunel" && (f.db != "" || f.signingKey != "") {
		return nil, errors.New("--synapse-db and --synapse-signing-key cannot be used with Tuwunel")
	}
	if f.tuwunelDump != "" && f.kind != "tuwunel" {
		return nil, errors.New("--tuwunel-dump requires --from-type tuwunel")
	}
	if f.tuwunelDump != "" && (f.masURL != "" || f.masDB != "") {
		return nil, errors.New("--tuwunel-dump cannot be combined with MAS; use --mas-db for MAS passwords and sessions")
	}
	var dump *migrate.TuwunelDump
	var err error
	if f.tuwunelDump != "" {
		if dump, err = migrate.OpenTuwunelDump(ctx, f.tuwunelDump); err != nil {
			return nil, err
		}
	}
	if f.requireLossless {
		if err := dump.CheckLosslessMaps(); err != nil {
			return nil, err
		}
	}
	s, err := f.openAPI(ctx)
	if err != nil {
		return nil, err
	}
	var bridgeUsers map[string]bool
	if dump != nil && f.allUsers {
		bridgeUsers, err = dump.BridgeUsers(s.userIDs(), s.serverName)
		if err != nil {
			return nil, err
		}
		skip := func(user migrate.SynapseUser) bool {
			if user.Admin || len(user.ExternalIDs) > 0 || user.UserID == s.adminID {
				delete(bridgeUsers, user.UserID)
				return false
			}
			if !bridgeUsers[user.UserID] {
				return false
			}
			slog.Info("skipping appservice account", "user", user.UserID)
			return true
		}
		s.users = slices.DeleteFunc(s.users, skip)
		s.deactivated = slices.DeleteFunc(s.deactivated, skip)
	}
	if dump != nil {
		passwordless, err := dump.PasswordlessUsers()
		if err != nil {
			return nil, err
		}
		s.deactivated = slices.DeleteFunc(s.deactivated, func(u migrate.SynapseUser) bool {
			if !passwordless[u.UserID] {
				return false
			}
			u.Deactivated, u.Passwordless = false, true
			s.users = append(s.users, u)
			return true
		})
	}
	if f.requireLossless {
		if err := dump.CheckUserInventory(s.userIDs(), "@"+f.serverUser+":"+s.serverName, bridgeUsers); err != nil {
			return nil, err
		}
	}
	s.skipMissingMedia = f.skipMissingMedia
	s.historyAtCheckpoint = f.historyAtCheckpoint
	s.dump = dump
	if f.masURL != "" {
		if f.adminToken == "" || f.masToken == "" && f.masClientID == "" {
			return nil, errors.New("--from-mas-url requires --from-admin-token and either --from-mas-token or MAS client credentials")
		}
		if f.masClientID != "" {
			s.mas, err = migrate.NewMASWithClientCredentials(f.masURL, f.masClientID, f.masClientSecret)
		} else {
			s.mas, err = migrate.NewMAS(f.masURL, f.masToken)
		}
		if err != nil {
			return nil, err
		}
	}
	if f.masDB != "" {
		if s.masDB, err = migrate.OpenMASDB(ctx, f.masDB); err != nil {
			return nil, err
		}
	}
	if f.db == "" {
		return s, nil
	}
	s.db, err = migrate.OpenSynapseDB(ctx, f.db)
	return s, err
}

func (f *sourceFlags) openAPI(ctx context.Context) (*source, error) {
	base, err := mx.New(f.url, "")
	if err != nil {
		return nil, fmt.Errorf("--from: %w", err)
	}
	if f.adminToken == "" && (len(f.users) > 0 || f.allUsers) {
		return nil, errors.New("--users and --all-users require --from-admin-token")
	}
	switch {
	case f.adminToken != "":
		if len(f.users) == 0 && !f.allUsers {
			return nil, errors.New("--from-admin-token requires --users or --all-users")
		}
		admin, err := whoami(ctx, mx.WithToken(base, f.adminToken))
		if err != nil {
			return nil, fmt.Errorf("source: %w", err)
		}
		var bridges []*migrate.Bridge
		for _, path := range f.bridges {
			b, err := migrate.LoadBridge(path, base)
			if err != nil {
				return nil, err
			}
			if slices.ContainsFunc(bridges, func(old *migrate.Bridge) bool { return old.ID == b.ID }) {
				return nil, fmt.Errorf("duplicate source appservice %s", b.ID)
			}
			bridges = append(bridges, b)
		}
		users, err := migrate.SelectSynapseUsers(ctx, admin, f.users, f.masURL == "", bridges...)
		if err != nil {
			return nil, err
		}
		users = slices.DeleteFunc(users, func(u migrate.SynapseUser) bool {
			return u.AppserviceID != "" && slices.Contains(f.skipAppservices, u.AppserviceID)
		})
		if f.kind == "tuwunel" {
			bot := "@" + f.serverUser + ":" + admin.UserID.Homeserver()
			users = slices.DeleteFunc(users, func(u migrate.SynapseUser) bool { return u.UserID == bot })
		}
		s := &source{allUsers: f.allUsers, serverName: admin.UserID.Homeserver(), admin: admin, adminID: string(admin.UserID), bridges: bridges}
		for _, u := range users {
			if f.kind == "tuwunel" {
				u.AppserviceID, u.Passwordless = "", false
			}
			if u.AppserviceID != "" && f.db == "" {
				return nil, fmt.Errorf("%s: bridge account preservation requires --synapse-db", u.UserID)
			}
			if u.AppserviceID != "" && !slices.ContainsFunc(bridges, func(b *migrate.Bridge) bool { return b.ID == u.AppserviceID }) {
				return nil, fmt.Errorf("%s has bridge account data; supply --from-appservice-registration for appservice %s", u.UserID, u.AppserviceID)
			}
			if u.Deactivated {
				s.deactivated = append(s.deactivated, u)
			} else {
				s.users = append(s.users, u)
			}
		}
		return s, nil
	case f.token != "":
		c, err := whoami(ctx, mx.WithToken(base, f.token))
		if err != nil {
			return nil, fmt.Errorf("source: %w", err)
		}
		return &source{serverName: c.UserID.Homeserver(), single: &migrate.Session{UserID: string(c.UserID), Client: c}}, nil
	case f.user != "":
		if f.password == "" {
			return nil, errors.New("--from-user requires --from-password")
		}
		c, err := mx.Login(ctx, base, f.user, f.password)
		if err != nil {
			return nil, fmt.Errorf("source login: %w", err)
		}
		return &source{serverName: c.UserID.Homeserver(), single: migrate.NewEphemeralSession(string(c.UserID), c)}, nil
	}
	return nil, errors.New("one of --from-token, --from-user or --from-admin-token is required")
}

func whoami(ctx context.Context, c *mautrix.Client) (*mautrix.Client, error) {
	who, err := c.Whoami(ctx)
	if err != nil {
		return nil, err
	}
	c.UserID, c.DeviceID = who.UserID, who.DeviceID
	return c, nil
}

func (s *source) userIDs() map[string]bool {
	ids := map[string]bool{}
	if s.single != nil {
		ids[s.single.UserID] = true
	}
	for _, u := range slices.Concat(s.users, s.deactivated) {
		ids[u.UserID] = true
	}
	return ids
}

// each runs fn per user, continuing past failures.
func (s *source) each(ctx context.Context, fn func(*migrate.Session) error) error {
	if s.single != nil {
		progress.Count(ctx, "Accounts", 0, 1)
		err := fn(s.single)
		s.single.Close(context.WithoutCancel(ctx))
		if ctx.Err() == nil {
			progress.Count(ctx, "Accounts", 1, 1)
		}
		return err
	}
	errs := make([]error, len(s.users))
	var done atomic.Int64
	progress.Count(ctx, "Accounts", 0, len(s.users))
	parallel(ctx, s.jobs, len(s.users), func(i int) {
		u := s.users[i]
		sess, relock, err := s.open(ctx, u)
		if err != nil {
			slog.Error("skipping user", "user", u.UserID, "err", err)
			errs[i] = fmt.Errorf("%s: %w", u.UserID, err)
		} else {
			err = fn(sess)
			relock()
			sess.Close(context.WithoutCancel(ctx))
			if err != nil && ctx.Err() == nil {
				slog.Error("user failed", "user", sess.UserID, "err", err)
				errs[i] = fmt.Errorf("%s: %w", sess.UserID, err)
			}
		}
		progress.Count(ctx, "Accounts", int(done.Add(1)), len(s.users))
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	failures := slices.DeleteFunc(errs, func(err error) bool { return err == nil })
	if len(failures) > 0 {
		return fmt.Errorf("%d of %d users failed: %w", len(failures), len(s.users), errors.Join(failures...))
	}
	return nil
}

// open unlocks a locked account until relock.
func (s *source) open(ctx context.Context, u migrate.SynapseUser) (*migrate.Session, func(), error) {
	var sess *migrate.Session
	var err error
	var relock func()
	// Appservice Whoami is subject to account locks too.
	if u.Locked && u.AppserviceID != "" {
		relock, err = migrate.UnlockTemporarily(ctx, s.admin, u.UserID)
		if err != nil {
			return nil, nil, err
		}
	}
	switch {
	case u.AppserviceID != "":
		for _, b := range s.bridges {
			if b.ID == u.AppserviceID {
				sess, err = b.SourceSession(ctx, u)
				break
			}
		}
		if sess == nil && err == nil {
			err = errors.New("source appservice registration is missing")
		}
	case s.mas != nil:
		sess, err = s.mas.Impersonate(ctx, s.admin, u, impersonationTTL)
	case u.UserID == s.adminID:
		// Synapse refuses to impersonate the calling admin.
		sess = &migrate.Session{UserID: s.adminID, Client: s.admin, Admin: u.Admin, Locked: u.Locked, Suspended: u.Suspended, ShadowBanned: u.ShadowBanned, Guest: u.Guest, ExternalIDs: u.ExternalIDs}
	default:
		sess, err = migrate.Impersonate(ctx, s.admin, u, impersonationTTL)
	}
	if err != nil {
		if relock != nil {
			relock()
		}
		return nil, nil, err
	}
	if relock != nil {
		return sess, relock, nil
	}
	if !u.Locked {
		return sess, func() {}, nil
	}
	if s.mas != nil && u.AppserviceID == "" {
		relock, err = s.mas.UnlockTemporarily(ctx, u.UserID)
	} else {
		relock, err = migrate.UnlockTemporarily(ctx, s.admin, u.UserID)
	}
	if err != nil {
		sess.Close(context.WithoutCancel(ctx))
		return nil, nil, err
	}
	return sess, relock, nil
}

func (s *source) exporter(a *archive.Archive) *migrate.Exporter {
	return &migrate.Exporter{AllUsers: s.allUsers, SkipMissingMedia: s.skipMissingMedia, HistoryAtCheckpoint: s.historyAtCheckpoint, Archive: a, Admin: s.admin, DB: s.db, MAS: s.mas, MASDB: s.masDB, TuwunelDump: s.dump, Bridges: s.bridges}
}

func (s *source) Close() {
	if s.db != nil {
		_ = s.db.Close()
	}
	if s.masDB != nil {
		_ = s.masDB.Close()
	}
}

type destFlags struct {
	url, token, password, regToken, adminToken string
	oauth                                      bool
	bridges                                    []string
}

type relayFlags struct {
	name, listen, cert, key string
}

func (f *destFlags) register(cmd *cobra.Command) {
	fs := cmd.Flags()
	fs.StringVar(&f.url, "to", "", "Continuwuity client API URL or unix:///path")
	envVar(fs, &f.token, "to-token", "TO_TOKEN", "access token of an existing destination account (single user only) [$EXOWODUS_TO_TOKEN]")
	fs.BoolVar(&f.oauth, "to-oauth", false, "log in to an existing destination account in a browser (single user only)")
	envVar(fs, &f.password, "to-password", "TO_PASSWORD", "password for the destination account (single user only) [$EXOWODUS_TO_PASSWORD]")
	envVar(fs, &f.regToken, "registration-token", "REGISTRATION_TOKEN", "Continuwuity registration token used to create accounts [$EXOWODUS_REGISTRATION_TOKEN]")
	envVar(fs, &f.adminToken, "to-admin-token", "TO_ADMIN_TOKEN", "access token of a Continuwuity server admin, to restore admin rights and recreate local-only rooms [$EXOWODUS_TO_ADMIN_TOKEN]")
	fs.StringSliceVar(&f.bridges, "appservice-registration", nil, "registration YAML of a source appservice (bridge) to move along, same server name only (repeatable)")
	_ = cmd.MarkFlagRequired("to")
	cmd.MarkFlagsMutuallyExclusive("to-token", "to-password", "to-oauth")
}

func (f *destFlags) importer(ctx context.Context, a *archive.Archive, migrated map[string]bool) (*migrate.Importer, error) {
	if (f.token != "" || f.password != "" || f.oauth) && len(migrated) != 1 {
		return nil, errors.New("--to-token, --to-password and --to-oauth can only be used when migrating a single user")
	}
	dest, err := mx.New(f.url, "")
	if err != nil {
		return nil, fmt.Errorf("--to: %w", err)
	}
	im := &migrate.Importer{
		Archive:           a,
		Dest:              dest,
		DestToken:         f.token,
		DestPassword:      f.password,
		RegistrationToken: f.regToken,
		Migrated:          migrated,
	}
	if f.adminToken != "" {
		if im.Admin, err = migrate.NewContinuwuityAdmin(ctx, mx.WithToken(im.Dest, f.adminToken)); err != nil {
			return nil, err
		}
	}
	if len(f.bridges) > 0 && im.Admin == nil {
		return nil, errors.New("--appservice-registration requires --to-admin-token")
	}
	if len(f.bridges) > 0 && im.Admin.ServerName() != a.Manifest.ServerName {
		return nil, errors.New("--appservice-registration requires the same server name")
	}
	for _, path := range f.bridges {
		b, err := migrate.LoadBridge(path, im.Dest)
		if err != nil {
			return nil, err
		}
		im.Bridges = append(im.Bridges, b)
	}
	if f.oauth {
		if im.DestOAuth, err = mx.LoginOAuth(ctx, dest); err != nil {
			return nil, fmt.Errorf("--to-oauth: %w", err)
		}
		im.DestToken = im.DestOAuth.AccessToken
	}
	return im, nil
}

func newExportCmd() *cobra.Command {
	var src sourceFlags
	var dir string
	var skipRooms []string
	var jobs int
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export accounts from the source homeserver into an archive",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (result error) {
			started := false
			defer func() {
				if result != nil && !started {
					result = fmt.Errorf("export did not start; export-report.json was not updated: %w", result)
				}
			}()
			if jobs < 1 {
				return errors.New("--jobs must be at least 1")
			}
			ctx := cmd.Context()
			s, err := src.open(ctx)
			if err != nil {
				return err
			}
			defer s.Close()
			a, err := archive.Create(dir, s.serverName)
			if err != nil {
				return err
			}
			resume, err := src.exportResume(ctx, s, a)
			if err != nil {
				return err
			}
			if resume != nil {
				defer resume.Close()
			}
			if err := a.SetSkippedRooms(skipRooms); err != nil {
				return err
			}
			if err := a.BeginExport(); err != nil {
				return err
			}
			started = true
			defer func() { result = errors.Join(result, a.FinishExport(result)) }()
			if src.requireLossless {
				if err := a.RequireLossless(); err != nil {
					return err
				}
			}
			exp := s.exporter(a)
			exp.Resume = resume
			if resume != nil {
				if err := resume.RetainDump(ctx, src.tuwunelDump); err != nil {
					return err
				}
			} else if s.dump != nil {
				if err := s.dump.Retain(a); err != nil {
					return err
				}
			}
			var users []*archive.User
			if resume != nil {
				pending := make([]migrate.SynapseUser, 0, len(s.users))
				for _, u := range s.users {
					cached, err := exp.ResumeUser(ctx, u.UserID)
					if err != nil {
						return err
					}
					if cached != nil {
						users = append(users, cached)
					} else {
						pending = append(pending, u)
					}
				}
				s.users = pending
			}
			s.jobs = jobs
			var usersMu sync.Mutex
			err = s.each(ctx, func(sess *migrate.Session) error {
				u, err := exp.ExportUser(ctx, sess)
				if err != nil {
					return err
				}
				usersMu.Lock()
				users = append(users, u)
				usersMu.Unlock()
				if s.admin == nil {
					// Without admin access, rooms are exported as their member.
					return exportRooms(ctx, exp, users, sess.Client, jobs)
				}
				return nil
			})
			if ctx.Err() != nil {
				return ctx.Err()
			}
			for _, d := range s.deactivated {
				_, derr := exp.ExportDeactivated(ctx, d.UserID)
				err = errors.Join(err, derr)
			}
			if s.admin != nil {
				err = errors.Join(err, exportRooms(ctx, exp, users, nil, jobs))
			}
			if src.signingKey != "" {
				err = errors.Join(err, exp.ExportRelayKeys(ctx, src.signingKey))
			}
			if s.dump != nil && s.dump.HasRelayData() {
				err = errors.Join(err, exp.ExportTuwunelRelayKeys())
			}
			return errors.Join(err, exp.ExportServer(ctx))
		},
	}
	src.register(cmd)
	cmd.Flags().StringVar(&src.signingKey, "synapse-signing-key", "", "Synapse signing key file: with --synapse-db, rooms only your server was in move with their original events")
	cmd.Flags().StringVar(&dir, "archive", defaultArchiveDir(), "archive directory")
	cmd.Flags().StringArrayVar(&skipRooms, "skip-room", nil, "omit a whole room from export and import (repeatable)")
	cmd.Flags().IntVar(&jobs, "jobs", 1, "accounts or rooms to export at once")
	return cmd
}

func newImportCmd() *cobra.Command {
	var dst destFlags
	var relayOpts relayFlags
	var dir string
	var adoptExisting []string
	var skipRooms []string
	var requireLossless bool
	var skipPrivateReceipts, skipThreadedReceipts, archiveDepartedRooms, deactivatedIDOnly bool
	cmd := &cobra.Command{
		Use:   "import",
		Short: "Import an archive into Continuwuity",
		Long: `Import an archive into Continuwuity. The source server is not contacted, so
rooms are rejoined through the other servers participating in them. Use this
after replacing Synapse with Continuwuity on the same server name.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if err := validateRelayName(relayOpts.name); err != nil {
				return err
			}
			a, err := archive.Open(dir)
			if err != nil {
				return err
			}
			if err := a.CheckExport(); err != nil {
				return err
			}
			lock, err := a.LockImport()
			if err != nil {
				return err
			}
			defer lock.Close()
			if len(skipRooms) > 0 {
				excluded := append(slices.Collect(maps.Keys(a.Manifest.SkippedRooms)), skipRooms...)
				if err := a.SetSkippedRooms(excluded); err != nil {
					return err
				}
			}
			users, err := a.Users()
			if err != nil {
				return err
			}
			migrated := map[string]bool{}
			for _, u := range users {
				migrated[u.UserID] = true
			}
			rooms, err := a.RoomHeaders()
			if err != nil {
				return err
			}
			im, err := dst.importer(ctx, a, migrated)
			if err != nil {
				return err
			}
			im.RequireLossless = requireLossless || a.Manifest.RequireLossless
			im.SkipPrivateReceipts = skipPrivateReceipts
			im.SkipThreadedReceipts = skipThreadedReceipts
			im.ArchiveDepartedRooms = archiveDepartedRooms
			im.DeactivatedIDOnly = deactivatedIDOnly
			im.SetArchiveOnlyRooms(rooms)
			srv, err := a.ReadServer()
			if err != nil {
				return err
			}
			users, err = im.FilterBridgeAccounts(ctx, users, srv)
			if err != nil {
				return err
			}
			if err := im.SetAdoptExistingUsers(users, adoptExisting); err != nil {
				return err
			}
			if err := im.CheckBridgePreservation(ctx, rooms, srv, relayOpts.name != ""); err != nil {
				return importPreflightFailure(a, err)
			}
			var rl *relay.Relay
			if len(rooms) > 0 && relayOpts.name != "" {
				rl, err = startRelay(ctx, a, relayOpts, im)
				if err != nil {
					return err
				}
				defer func() {
					stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
					defer cancel()
					_ = rl.Stop(stopCtx)
				}()
				if err := im.Admin.CheckRelay(ctx, relayOpts.name); err != nil {
					return importPreflightFailure(a, fmt.Errorf("relay preflight: %w", err))
				}
			}
			for _, b := range im.Bridges {
				if err := b.Hold(ctx, im.Admin); err != nil {
					return fmt.Errorf("hold appservice %s: %w", b.ID, err)
				}
			}
			if err := im.CheckDestination(ctx, users); err != nil {
				return importPreflightFailure(a, fmt.Errorf("destination preflight: %w", err))
			}
			if err := im.PrepareOutbox(ctx, srv, rooms); err != nil {
				return err
			}
			if err := im.LoadThreadedReceipts(ctx, users, srv); err != nil {
				return err
			}
			if im.RequireLossless {
				if err := im.CheckLosslessImportContext(ctx, users, rooms, srv, relayOpts.name != ""); err != nil {
					return err
				}
			}
			if im.Admin != nil && (needsAppservice(users, rooms, srv) || len(users) > 0) {
				unregister, err := registerAppservice(ctx, im)
				if err != nil {
					return err
				}
				defer unregister()
			}
			if err := im.CheckRegistration(ctx); err != nil {
				return importPreflightFailure(a, fmt.Errorf("destination registration preflight: %w", err))
			}

			defer im.Close(context.WithoutCancel(ctx))
			var reports []*migrate.Report
			var jobs []*migrate.UserJob
			var failed int
			// Ordinary accounts must exist before bridges reserve their namespaces.
			slices.SortStableFunc(users, func(a, b *archive.User) int {
				if (a.AppserviceID == "") == (b.AppserviceID == "") {
					return 0
				}
				if a.AppserviceID == "" {
					return -1
				}
				return 1
			})
			bridgesReady := false
			for i, u := range users {
				if u.AppserviceID != "" && !bridgesReady {
					if err := im.RestoreBridges(ctx, srv); err != nil {
						return err
					}
					bridgesReady = true
				}
				progress.Count(ctx, "Prepare accounts", i, len(users))
				job, err := im.PrepareUser(ctx, u)
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err != nil {
					slog.Error("user failed", "user", u.UserID, "err", err)
					reports = append(reports, &migrate.Report{SourceUserID: u.UserID, Failures: []migrate.Failure{{Step: "prepare", Error: err.Error()}}})
					failed++
					continue
				}
				jobs = append(jobs, job)
				if len(job.Report.Failures) > 0 {
					failed++
				}
			}
			progress.Count(ctx, "Prepare accounts", len(users), len(users))
			if failed > 0 {
				for _, job := range jobs {
					reports = append(reports, job.Report)
				}
				for _, report := range reports {
					report.PreparationOnly = true
				}
				notes := []string{"Room import, queued deliveries and account status changes were deferred because account preparation failed. Fix the reported errors and rerun with the same archive."}
				printSummary(cmd.OutOrStdout(), a, users, reports, nil, notes)
				reportErr := a.WriteImportReport(struct {
					Users []*migrate.Report `json:"users"`
					Notes []string          `json:"notes"`
				}{reports, notes})
				return errors.Join(reportErr, migrationFailures(reports, nil, nil))
			}
			if err := im.RestoreBridges(ctx, srv); err != nil {
				return err
			}
			var roomReports []*migrate.RoomReport
			if rl != nil {
				roomReports, rooms = im.RelayRooms(ctx, rooms, rl)
			}
			if len(rooms) > 0 {
				roomReports = append(roomReports, im.ReplayRooms(ctx, rooms)...)
			}
			for i, job := range jobs {
				progress.Count(ctx, "Finish accounts", i, len(jobs))
				rep, err := im.FinishUser(ctx, job, nil)
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err != nil {
					slog.Error("user failed", "user", job.User.UserID, "err", err)
					job.Report.Failures = append(job.Report.Failures, migrate.Failure{Step: "finish", Error: err.Error()})
					reports = append(reports, job.Report)
					failed++
					continue
				}
				reports = append(reports, rep)
			}
			progress.Count(ctx, "Finish accounts", len(jobs), len(jobs))
			printRoomSummary(cmd.OutOrStdout(), roomReports)
			finishErr := finishImport(ctx, cmd.OutOrStdout(), im, a, users, reports, roomReports, nil)
			if failed > 0 {
				return errors.Join(finishErr, fmt.Errorf("%d of %d users failed", failed, len(users)))
			}
			return finishErr
		},
	}
	dst.register(cmd)
	fs := cmd.Flags()
	fs.StringArrayVar(&skipRooms, "skip-room", nil, "leave this room in the archive without restoring it (repeatable; saved for later imports)")
	fs.StringSliceVar(&adoptExisting, "adopt-existing-user", nil, "restore this existing passwordless account after an earlier import failed before saving ownership (repeatable; overwrites its account data)")
	fs.StringVar(&relayOpts.name, "relay-name", "", "temporary federation relay server name for original-event transfer (requires exported signing key and PDUs)")
	fs.BoolVar(&requireLossless, "require-lossless", false, "require preservation checks (inherited from the export)")
	fs.BoolVar(&skipPrivateReceipts, "skip-private-receipts", false, "omit private read positions; keep message and session verification")
	fs.BoolVar(&skipThreadedReceipts, "skip-threaded-receipts", false, "omit per-thread read positions")
	fs.BoolVar(&archiveDepartedRooms, "archive-departed-rooms", false, "keep rooms with no joined local users in the archive only")
	fs.BoolVar(&deactivatedIDOnly, "deactivated-id-only", false, "recreate deactivated IDs without restoring their account data; refuse accounts with saved logins or devices")
	fs.StringVar(&relayOpts.listen, "relay-listen", ":8448", "address the relay listens on")
	fs.StringVar(&relayOpts.cert, "relay-tls-cert", "", "TLS certificate of the relay; self-signed when unset")
	fs.StringVar(&relayOpts.key, "relay-tls-key", "", "TLS key of the relay")
	fs.StringVar(&dir, "archive", defaultArchiveDir(), "archive directory")
	return cmd
}

func importPreflightFailure(a *archive.Archive, err error) error {
	reportErr := a.WriteImportReport(struct {
		Failures []migrate.Failure `json:"failures"`
		Notes    []string          `json:"notes"`
	}{
		Failures: []migrate.Failure{{Step: "preflight", Error: err.Error()}},
		Notes:    []string{"Account and room import did not start because destination preflight failed."},
	})
	return errors.Join(err, reportErr)
}

func validateRelayName(name string) error {
	if name == "" {
		return nil
	}
	u, err := url.Parse("https://" + name)
	if err != nil || u.Host != name || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(name, "\\ \t\r\n") || strings.HasSuffix(name, ":") || strings.Count(name, ":") > 1 && !strings.HasPrefix(name, "[") {
		return errors.New("--relay-name must be a Matrix server name such as relay.example.org, without https:// or a path")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("--relay-name has an invalid port")
		}
	}
	return nil
}

func newMigrateCmd() *cobra.Command {
	var src sourceFlags
	var dst destFlags
	var dir string
	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "Export and import in one pass while the source is online",
		Long: `Export each user and import it into Continuwuity immediately. With a new
server name, the old account invites the new one into every room and hands
over its power level, so invite-only and local-only rooms are kept.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			src.preservationDefault()
			if len(src.bridges) > 0 || len(dst.bridges) > 0 {
				return errors.New("appservices require separate export and import with original event IDs")
			}
			if src.requireLossless {
				return errors.New("--require-lossless requires separate export and import with a relay, not streaming migrate")
			}
			ctx := cmd.Context()
			s, err := src.open(ctx)
			if err != nil {
				return err
			}
			defer s.Close()
			if slices.ContainsFunc(s.users, func(u migrate.SynapseUser) bool { return u.AppserviceID != "" }) {
				return errors.New("bridge accounts require separate export and import on the original server name")
			}
			a, err := archive.Create(dir, s.serverName)
			if err != nil {
				return err
			}
			lock, err := a.LockImport()
			if err != nil {
				return err
			}
			defer lock.Close()
			im, err := dst.importer(ctx, a, s.userIDs())
			if err != nil {
				return err
			}
			if im.Admin != nil && slices.ContainsFunc(s.users, func(u migrate.SynapseUser) bool { return u.Guest }) {
				unregister, err := registerAppservice(ctx, im)
				if err != nil {
					return err
				}
				defer unregister()
			}
			defer im.Close(context.WithoutCancel(ctx))
			exp := s.exporter(a)
			var users []*archive.User
			var reports []*migrate.Report
			err = s.each(ctx, func(sess *migrate.Session) error {
				u, err := exp.ExportUser(ctx, sess)
				if err != nil {
					return fmt.Errorf("export: %w", err)
				}
				users = append(users, u)
				rep, err := im.ImportUser(ctx, u, sess)
				if err != nil {
					return fmt.Errorf("import: %w", err)
				}
				reports = append(reports, rep)
				return nil
			})
			if ctx.Err() != nil {
				return ctx.Err()
			}
			for _, d := range s.deactivated {
				u, derr := exp.ExportDeactivated(ctx, d.UserID)
				if derr == nil {
					users = append(users, u)
					var rep *migrate.Report
					if rep, derr = im.ImportUser(ctx, u, nil); derr == nil {
						reports = append(reports, rep)
					}
				}
				err = errors.Join(err, derr)
			}
			err = errors.Join(err, exp.ExportDepartedRooms(ctx, nil), exp.ExportServer(ctx))
			return finishImport(ctx, cmd.OutOrStdout(), im, a, users, reports, nil, err)
		},
	}
	src.register(cmd)
	dst.register(cmd)
	cmd.Flags().StringVar(&dir, "archive", defaultArchiveDir(), "archive directory used as working state")
	return cmd
}

func newLinkSSOCmd() *cobra.Command {
	var dir, to, adminToken string
	cmd := &cobra.Command{
		Use:   "link-sso",
		Short: "Link migrated users to their SSO identities once OIDC is enabled",
		Long: `Configuring OIDC on Continuwuity turns off password logins, which the import
needs, and linking identities needs OIDC. Run the import first, then enable
OIDC, then run this command.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			a, err := archive.Open(dir)
			if err != nil {
				return err
			}
			c, err := mx.New(to, adminToken)
			if err != nil {
				return err
			}
			admin, err := migrate.NewContinuwuityAdmin(ctx, c)
			if err != nil {
				return err
			}
			linked, failures := migrate.LinkSSO(ctx, a, admin)
			out := cmd.OutOrStdout()
			for _, f := range failures {
				fmt.Fprintf(out, "%s %s: %s\n", f.Step, f.Target, f.Error)
			}
			fmt.Fprintf(out, "%d users linked to their SSO identity\n", linked)
			if len(failures) > 0 {
				return fmt.Errorf("%d links failed", len(failures))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "archive", defaultArchiveDir(), "archive directory")
	cmd.Flags().StringVar(&to, "to", "", "Continuwuity client API URL or unix:///path")
	envVar(cmd.Flags(), &adminToken, "to-admin-token", "TO_ADMIN_TOKEN", "access token of a Continuwuity server admin [$EXOWODUS_TO_ADMIN_TOKEN]")
	_ = cmd.MarkFlagRequired("to")
	return cmd
}

func newProxyCmd() *cobra.Command {
	var dir, listen, upstream, pepper, macaroonSecret, signingKey, masConfig string
	cmd := &cobra.Command{
		Use:   "proxy",
		Short: "Serve Continuwuity with old sessions, passwords and media links kept working",
		Long: `Run in front of Continuwuity, for both client and federation traffic. The
proxy swaps old Synapse access tokens for the migrated sessions, sets each
user's Synapse password on their first login (needs export --synapse-db), and
serves media under its old IDs.

Without --upstream it only serves archived media, for a retired server name.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := archive.Open(dir)
			if err != nil {
				return err
			}
			var up *url.URL
			if upstream != "" {
				if up, err = url.Parse(upstream); err != nil {
					return err
				}
			}
			key, err := proxy.SynapseMacaroonKey(macaroonSecret, signingKey)
			if err != nil {
				return err
			}
			var schemes map[int]proxy.MASScheme
			if masConfig != "" {
				if schemes, err = proxy.LoadMASSchemes(masConfig); err != nil {
					return err
				}
			}
			p, err := proxy.New(a, up, pepper, key, schemes)
			if err != nil {
				return err
			}
			defer p.Close()
			if err := p.StartOutbox(cmd.Context()); err != nil {
				return err
			}
			stopRetirement := p.WatchRetirement(cmd.Context())
			defer stopRetirement()
			srv := &http.Server{Addr: listen, Handler: p, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
			stopped := make(chan struct{})
			go func() {
				defer close(stopped)
				<-cmd.Context().Done()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = srv.Shutdown(ctx)
			}()
			slog.Info("listening", "addr", listen, "upstream", upstream)
			if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			<-stopped
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "archive", defaultArchiveDir(), "archive directory")
	cmd.Flags().StringVar(&listen, "listen", ":8008", "address to listen on")
	cmd.Flags().StringVar(&upstream, "upstream", "", "Continuwuity URL or unix:///path to forward to")
	envVar(cmd.Flags(), &pepper, "synapse-password-pepper", "SYNAPSE_PASSWORD_PEPPER", "Synapse password_config.pepper, if set [$EXOWODUS_SYNAPSE_PASSWORD_PEPPER]")
	envVar(cmd.Flags(), &macaroonSecret, "synapse-macaroon-secret", "SYNAPSE_MACAROON_SECRET", "Synapse macaroon_secret_key (or registration_shared_secret if unset), to keep guests logged in [$EXOWODUS_SYNAPSE_MACAROON_SECRET]")
	cmd.Flags().StringVar(&masConfig, "mas-config", "", "MAS configuration file, for password schemes with a secret or Unicode normalization")
	cmd.Flags().StringVar(&signingKey, "synapse-signing-key", "", "Synapse signing key file, when neither macaroon_secret_key nor registration_shared_secret is set")
	return cmd
}

func registerAppservice(ctx context.Context, im *migrate.Importer) (unregister func(), err error) {
	if im.Appservice, err = migrate.RegisterAppservice(ctx, im.Admin, im.Dest); err != nil {
		return nil, err
	}
	return func() {
		slog.Info("unregistering migration appservice")
		if err := im.Appservice.Unregister(context.WithoutCancel(ctx), im.Admin); err != nil {
			slog.Error("could not unregister the exowodus appservice", "err", err)
		}
	}, nil
}

func finishImport(ctx context.Context, out io.Writer, im *migrate.Importer, a *archive.Archive, users []*archive.User, reports []*migrate.Report, rooms []*migrate.RoomReport, exportErr error) error {
	var notes []string
	var failures []migrate.Failure
	if ctx.Err() == nil {
		reports = retryJoins(ctx, im, users, reports)
	}
	if ctx.Err() == nil {
		slog.Info("restoring server data")
		notes, failures = im.ImportServer(ctx)
	}
	if exportErr != nil {
		failures = append(failures, migrate.Failure{Step: "migrate", Error: exportErr.Error()})
	}
	notes = append(notes, im.HeldBridgeNotes()...)
	if ctx.Err() == nil {
		slog.Info("restoring pending invites")
		failures = append(failures, im.RestoreInvites(ctx, users)...)
	}
	if ctx.Err() == nil {
		slog.Info("restoring pending knocks")
		failures = append(failures, im.RestoreKnocks(ctx, users)...)
	}
	if ctx.Err() == nil && im.RequireLossless {
		slog.Info("verifying destination sessions")
		failures = append(failures, im.VerifySessions(ctx, users)...)
	}
	if ctx.Err() == nil && migrationFailures(reports, rooms, failures) == nil && len(reports) == len(users) {
		slog.Info("applying account status")
		failures = append(failures, im.ApplyStatus(ctx, users)...)
	} else {
		notes = append(notes, "Account locks, suspensions and deactivations are deferred until migration succeeds.")
	}
	if ctx.Err() != nil {
		notes = append(notes, "Import was interrupted. Final checks may be unfinished; rerun with the same archive.")
	}
	complete := ctx.Err() == nil && migrationFailures(reports, rooms, failures) == nil && len(reports) == len(users)
	slog.Info("writing import report")
	reportErr := a.WriteImportReport(struct {
		Complete    bool                  `json:"complete"`
		BridgesHeld []string              `json:"bridge_deliveries_held,omitempty"`
		Users       []*migrate.Report     `json:"users"`
		Rooms       []*migrate.RoomReport `json:"rooms,omitempty"`
		Failures    []migrate.Failure     `json:"failures,omitempty"`
		Notes       []string              `json:"notes,omitempty"`
	}{Complete: complete, BridgesHeld: im.HeldBridges(), Users: reports, Rooms: rooms, Failures: failures, Notes: notes})
	if reportErr == nil {
		slog.Info("import report written", "complete", complete)
	}
	printSummary(out, a, users, reports, failures, notes)
	return errors.Join(ctx.Err(), exportErr, reportErr, migrationFailures(reports, rooms, failures))
}

func migrationFailures(users []*migrate.Report, rooms []*migrate.RoomReport, failures []migrate.Failure) error {
	count := len(failures)
	for _, r := range users {
		count += len(r.Failures)
	}
	for _, r := range rooms {
		count += len(r.Failures)
	}
	if count > 0 {
		return fmt.Errorf("migration incomplete: %d unresolved failures; see import-report.json", count)
	}
	return nil
}

// retryJoins retries failed joins: later-migrated accounts can now invite locally.
func retryJoins(ctx context.Context, im *migrate.Importer, users []*archive.User, reports []*migrate.Report) []*migrate.Report {
	if len(users) < 2 {
		return reports
	}
	byID := map[string]*archive.User{}
	for _, u := range users {
		byID[u.UserID] = u
	}
	for i, r := range reports {
		if ctx.Err() != nil {
			break
		}
		if !slices.ContainsFunc(r.Failures, func(f migrate.Failure) bool { return f.Step == "join" }) {
			continue
		}
		slog.Info("retrying failed joins", "user", r.SourceUserID)
		rep, err := im.ImportUser(ctx, byID[r.SourceUserID], nil)
		if err != nil {
			slog.Error("retry failed", "user", r.SourceUserID, "err", err)
			continue
		}
		reports[i] = rep
	}
	return reports
}

// The relay only answers the destination server, whose key comes from --to.
func startRelay(ctx context.Context, a *archive.Archive, f relayFlags, im *migrate.Importer) (*relay.Relay, error) {
	raw, err := a.SigningKey()
	if err != nil {
		return nil, err
	}
	if raw == "" {
		return nil, errors.New("--relay-name requires an exported signing key (Synapse signing-key file or Tuwunel global dump)")
	}
	if im.Admin == nil {
		return nil, errors.New("--relay-name requires --to-admin-token")
	}
	key, err := federation.ParseSynapseKey(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	keys, err := a.ServerKeys()
	if err != nil {
		return nil, err
	}
	rl := relay.New(f.name, a.Manifest.ServerName, key, keys)
	if err := rl.Trust(ctx, im.Admin.ServerName(), im.Dest); err != nil {
		return nil, err
	}
	return rl, rl.Start(f.listen, f.cert, f.key)
}

func exportRooms(ctx context.Context, exp *migrate.Exporter, users []*archive.User, member *mautrix.Client, jobs int) error {
	ids := migrate.LocalOnlyRooms(users)
	if len(exp.Bridges) > 0 {
		// Appservices may receive events in federated rooms too. Preserve that
		// history and include its IDs in the delivery filter.
		seen := map[string]bool{}
		for _, u := range users {
			for _, r := range u.Rooms {
				seen[r.RoomID] = true
			}
		}
		ids = slices.Sorted(maps.Keys(seen))
	}
	if exp.TuwunelDump != nil && exp.TuwunelDump.HasRelayData() && exp.AllUsers {
		var err error
		ids, err = exp.TuwunelDump.RoomIDs(ctx)
		if err != nil {
			return err
		}
		if !exp.HistoryAtCheckpoint {
			// Include live rooms so export detects rooms missing from the checkpoint.
			seen := map[string]bool{}
			for _, id := range ids {
				seen[id] = true
			}
			for _, u := range users {
				for _, r := range u.Rooms {
					if !seen[r.RoomID] {
						seen[r.RoomID] = true
						ids = append(ids, r.RoomID)
					}
				}
			}
		}
		slices.Sort(ids)
	}
	known := map[string]bool{}
	for _, u := range users {
		for _, m := range u.Media {
			known[m.MXC] = true
		}
	}
	errs := make([]error, len(ids))
	var done atomic.Int64
	progress.Count(ctx, "Rooms exported", 0, len(ids))
	parallel(ctx, jobs, len(ids), func(i int) {
		slog.Info("exporting room", "room", ids[i])
		if err := exp.ExportRoom(ctx, ids[i], known, member); err != nil {
			slog.Error("room export failed", "room", ids[i], "err", err)
			errs[i] = fmt.Errorf("%s: %w", ids[i], err)
		}
		progress.Count(ctx, "Rooms exported", int(done.Add(1)), len(ids))
	})
	errs = append(errs, exp.ExportDepartedRooms(ctx, known))
	return errors.Join(errs...)
}

// parallel calls fn for 0..n-1 on up to jobs goroutines until ctx is canceled.
func parallel(ctx context.Context, jobs, n int, fn func(int)) {
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(max(jobs, 1), n) {
		wg.Go(func() {
			for i := range next {
				fn(i)
			}
		})
	}
dispatch:
	for i := range n {
		select {
		case next <- i:
		case <-ctx.Done():
			break dispatch
		}
	}
	close(next)
	wg.Wait()
}

// needsAppservice reports whether the import must act as other users.
func needsAppservice(users []*archive.User, rooms []*archive.ArchivedRoom, srv *archive.Server) bool {
	if slices.ContainsFunc(rooms, func(r *archive.ArchivedRoom) bool { return !r.ArchiveOnly }) || (srv != nil && len(srv.Reports)+srv.ToDeviceCount() > 0) {
		return true
	}
	return slices.ContainsFunc(users, func(u *archive.User) bool {
		return u.CrossSigning != nil || len(u.Devices) > 0 || u.Guest || u.Passwordless || u.Deactivated
	})
}

func printRoomSummary(out io.Writer, reports []*migrate.RoomReport) {
	for _, r := range reports {
		if r.ArchiveOnly {
			fmt.Fprintf(out, "room %s: retained in archive; no local members to migrate\n", r.RoomID)
			continue
		}
		fmt.Fprintf(out, "room %s -> %s: %d events replayed, %d skipped, %d encrypted skipped, %d failures\n",
			r.RoomID, r.NewRoomID, r.Replayed, r.Skipped, r.Encrypted, len(r.Failures))
		for _, f := range r.Failures {
			fmt.Fprintf(out, "  - %s %s: %s\n", f.Step, f.Target, f.Error)
		}
		for _, w := range r.Warnings {
			fmt.Fprintf(out, "  ! %s\n", w)
		}
	}
}

func printSummary(out io.Writer, a *archive.Archive, users []*archive.User, reports []*migrate.Report, status []migrate.Failure, notes []string) {
	rooms := map[string]int{}
	admins := map[string]bool{}
	for _, u := range users {
		rooms[u.UserID] = len(u.Rooms)
		admins[u.UserID] = u.Admin
	}
	fmt.Fprintln(out)
	for _, r := range reports {
		if r.PreparationOnly {
			if len(r.Failures) > 0 {
				fmt.Fprintf(out, "%s: account preparation failed (%d failures); room import deferred\n", r.SourceUserID, len(r.Failures))
			} else {
				fmt.Fprintf(out, "%s -> %s: account prepared; room import deferred\n", r.SourceUserID, r.DestUserID)
			}
		} else {
			fmt.Fprintf(out, "%s -> %s: %d/%d rooms joined, %d failures\n",
				r.SourceUserID, r.DestUserID, r.RoomsJoined, rooms[r.SourceUserID], len(r.Failures))
		}
		for _, roomID := range r.SkippedRooms {
			fmt.Fprintf(out, "  skipped room %s\n", roomID)
		}
		for _, warning := range r.Warnings {
			fmt.Fprintf(out, "  ! %s\n", warning)
		}
		for _, f := range r.Failures {
			fmt.Fprintf(out, "  - %s %s: %s\n", f.Step, f.Target, f.Error)
		}
	}
	for _, f := range status {
		fmt.Fprintf(out, "%s %s: %s\n", f.Step, f.Target, f.Error)
	}
	for _, n := range notes {
		fmt.Fprintln(out, n)
	}
	if help := migrate.InviteHelp(reports); help != "" {
		fmt.Fprintln(out, "\n"+help)
	}
	var hinted bool
	for _, r := range reports {
		if !admins[r.SourceUserID] || r.AdminGranted || r.DestUserID == "" {
			continue
		}
		if !hinted {
			fmt.Fprintln(out, "\nRestore server admin rights by sending these in the Continuwuity admin room:")
			hinted = true
		}
		fmt.Fprintln(out, "  "+migrate.AdminHint(r.DestUserID))
	}
	if slices.ContainsFunc(users, func(u *archive.User) bool { return u.ShadowBanned }) {
		fmt.Fprintln(out, "\nContinuwuity has no shadow bans: run exowodus proxy, which enforces them")
	}
	if slices.ContainsFunc(users, func(u *archive.User) bool { return len(u.ExternalIDs) > 0 }) {
		fmt.Fprintln(out, "\nSome users log in with SSO: once OIDC is enabled on Continuwuity, run exowodus link-sso")
	}
	creds := a.CredentialsPath()
	if _, err := os.Stat(creds); err == nil {
		fmt.Fprintf(out, "\nGenerated passwords are in %s\n", creds)
	}
	if slices.ContainsFunc(reports, func(r *migrate.Report) bool { return r.PreparationOnly }) {
		fmt.Fprintf(out, "Account preparation details: %s/import-report.json\n", a.Dir)
	} else {
		fmt.Fprintf(out, "Per-user details: %s/users/*/import-report.json\n", a.Dir)
	}
}
