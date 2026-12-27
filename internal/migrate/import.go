package migrate

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"

	"exowodus/internal/archive"
	"exowodus/internal/mx"
	"exowodus/internal/outbox"
	"exowodus/internal/progress"
)

type Importer struct {
	RequireLossless      bool
	SkipPrivateReceipts  bool
	SkipThreadedReceipts bool
	ArchiveDepartedRooms bool
	DeactivatedIDOnly    bool
	Archive              *archive.Archive
	Dest                 *mautrix.Client
	// Without DestToken or DestPassword, accounts get generated passwords.
	DestToken string
	// DestOAuth refreshes DestToken when set.
	DestOAuth          *mautrix.Client
	DestPassword       string
	RegistrationToken  string
	AdoptExistingUsers map[string]bool
	// Migrated source user IDs; references between them are rewritten.
	Migrated map[string]bool

	// Admin and Appservice are optional.
	Admin              *ContinuwuityAdmin
	Appservice         *Appservice
	Bridges            []*Bridge
	bridgePreservation bool
	archivedBridges    []*Bridge
	localRooms         map[string]bool

	sessions                     map[string]destAccount
	media                        map[string]string
	rooms                        map[string]string
	roomFailures                 map[string]bool
	archiveOnlyRooms             map[string]bool
	bridgeAccounts               []string
	deactivatedAppserviceSenders []string
	protectedDeactivated         map[string]bool
	registrationNeeded           bool
	outboxSummary                *outbox.Summary
	// oldSessions and pending are loaded lazily.
	oldSessions map[string]archive.Session
	pending     map[string]archive.PendingPassword
	// eventMaps maps old event IDs to new ones, per room.
	eventMaps     map[string]map[string]string
	omittedEvents map[string]map[string]string
	// ghosts are deactivated once rooms are replayed.
	ghosts    map[string]bool
	aliases   map[string]bool
	published map[string]bool
	// members invite later users locally, avoiding federated invites.
	members map[string][]destAccount
	power   map[string]*event.PowerLevelsEventContent
	// registered holds the ghosts and puppets registered by this run.
	registered map[string]bool
}

type destAccount struct {
	id       string
	client   *mautrix.Client
	password string
	// generated passwords may be replaced by the proxy with the old one.
	generated bool
	ephemeral bool
}

type Report struct {
	PreparationOnly bool      `json:"preparation_only,omitempty"`
	SkippedRooms    []string  `json:"skipped_rooms,omitempty"`
	SourceUserID    string    `json:"source_user_id"`
	DestUserID      string    `json:"dest_user_id"`
	RoomsJoined     int       `json:"rooms_joined"`
	AdminGranted    bool      `json:"admin_granted,omitempty"`
	Failures        []Failure `json:"failures,omitempty"`
	Warnings        []string  `json:"warnings,omitempty"`
	// earlier is the user's report from a version before 0.0.14.
	earlier *Report
}

type Failure struct {
	Step   string `json:"step"`
	Target string `json:"target,omitempty"`
	Error  string `json:"error"`
}

func (r *Report) fail(step, target string, err error) {
	slog.Warn("step failed", "user", r.SourceUserID, "step", step, "target", target, "err", err)
	r.Failures = append(r.Failures, Failure{Step: step, Target: target, Error: err.Error()})
}

// InviteHelp lists rooms whose invite Continuwuity refused because Synapse
// before 1.162 sends stripped invite_room_state.
func InviteHelp(reports []*Report) string {
	var rooms strings.Builder
	for _, r := range reports {
		for _, f := range r.Failures {
			if f.Step == "join" && strings.Contains(f.Error, "violates the room event format") {
				fmt.Fprintf(&rooms, "  %s: %s\n", r.DestUserID, f.Target)
			}
		}
	}
	if rooms.Len() == 0 {
		return ""
	}
	return "Continuwuity refuses invites from Synapse older than 1.162. Not joined:\n" + rooms.String() +
		"Have a member on another server invite the new account, or upgrade the source Synapse, then rerun."
}

// ImportUser runs every phase. Call PrepareUser and FinishUser directly to
// replay rooms in between.
func (im *Importer) ImportUser(ctx context.Context, u *archive.User, src *Session) (*Report, error) {
	job, err := im.PrepareUser(ctx, u)
	if err != nil {
		return nil, err
	}
	return im.FinishUser(ctx, job, src)
}

type UserJob struct {
	User   *archive.User
	Report *Report
	acct   destAccount
	state  *archive.ImportState
}

func (j *UserJob) save(a *archive.Archive) error { return a.WriteImportState(j.User.UserID, j.state) }

func (j *UserJob) sameServer() bool {
	return mx.ServerName(j.User.UserID) == mx.ServerName(j.acct.id)
}

// PrepareUser creates accounts and restores devices before room import.
func (im *Importer) PrepareUser(ctx context.Context, u *archive.User) (*UserJob, error) {
	state, err := im.Archive.ReadImportState(u.UserID)
	if err != nil {
		return nil, err
	}
	if state.Status && (u.Deactivated || u.Locked || u.Suspended) {
		if state.DestUserID == "" {
			return nil, errors.New("completed account status has no destination user")
		}
		im.addMedia(state.Media)
		return &UserJob{User: u, Report: &Report{SourceUserID: u.UserID, DestUserID: state.DestUserID, AdminGranted: state.Admin, Warnings: slices.Clone(u.VerificationWarnings)}, acct: destAccount{id: state.DestUserID}, state: state}, nil
	}
	acct, err := im.destSession(ctx, u)
	if err != nil {
		return nil, err
	}
	state.DestUserID = acct.id
	job := &UserJob{User: u, Report: &Report{SourceUserID: u.UserID, DestUserID: acct.id, Warnings: slices.Clone(u.VerificationWarnings)}, acct: acct, state: state}
	rep := job.Report
	if state.Applied == nil {
		if rep.earlier, err = readReport(im.Archive.UserDir(u.UserID)); err != nil {
			return nil, err
		}
	}
	save := func() error { return job.save(im.Archive) }
	slog.Info("importing user", "user", u.UserID, "dest", acct.id)
	if u.Deactivated {
		// Only the account is recreated; ApplyStatus deactivates it.
		return job, save()
	}

	dir := im.Archive.UserDir(u.UserID)
	for _, m := range u.Media {
		if _, ok := state.Media[m.MXC]; ok {
			continue
		}
		mxc, err := mx.Upload(ctx, acct.client, filepath.Join(dir, m.File), m.ContentType, m.Filename)
		if err != nil {
			rep.fail("media", m.MXC, err)
			continue
		}
		state.Media[m.MXC] = mxc
		if err := save(); err != nil {
			return nil, err
		}
	}
	im.addMedia(state.Media)

	importProfile(ctx, acct.client, u, state, rep)

	if u.Admin && (u.Locked || u.Suspended) {
		rep.Warnings = append(rep.Warnings, "admin rights not granted: Continuwuity cannot lock or suspend admins")
	} else if u.Admin && im.Admin != nil && !state.Admin {
		if err := im.Admin.EnsureUserAdmin(ctx, acct.client, acct.id); err != nil {
			rep.fail("admin", acct.id, err)
		} else {
			state.Admin = true
		}
	}
	rep.AdminGranted = state.Admin

	if len(u.Emails) > 1 {
		rep.Warnings = append(rep.Warnings, "Continuwuity supports one email address per account; not restored: "+strings.Join(u.Emails[1:], ", "))
	}
	if len(u.Emails) > 0 && !state.Email {
		if im.Admin == nil {
			rep.fail("email", "", errors.New("restoring email addresses requires --to-admin-token"))
		} else if _, err := im.Admin.Run(ctx, "!admin users change-email "+acct.id+" "+u.Emails[0]); err != nil {
			rep.fail("email", u.Emails[0], err)
		} else {
			state.Email = true
		}
	}

	if job.sameServer() && u.CrossSigning != nil && !state.Signing {
		if err := importCrossSigning(ctx, acct, im.Appservice, u.CrossSigning); err != nil {
			rep.fail("cross_signing", "", err)
		} else {
			state.Signing = true
		}
	}

	secrets, err := im.Archive.ReadSecrets(u.UserID)
	if err != nil {
		return nil, err
	}
	if job.sameServer() && (len(u.Devices) > 0 || secrets != nil && (len(secrets.Tokens) > 0 || len(secrets.Devices) > 0)) {
		if im.Appservice == nil {
			rep.fail("devices", "", errors.New("restoring devices requires --to-admin-token"))
		} else {
			if err := im.importDevices(ctx, job, secrets); err != nil {
				return nil, err
			}
			if secrets != nil && len(secrets.Pushers) > 0 && !state.Pushers {
				before := len(rep.Failures)
				im.importPushers(ctx, job, secrets.Pushers)
				state.Pushers = len(rep.Failures) == before
			}
		}
	}
	if job.sameServer() && u.Dehydrated != nil && !state.Dehydrated {
		if err := importDehydrated(ctx, acct.client, u.Dehydrated, secrets); err != nil {
			rep.fail("dehydrated_device", u.Dehydrated.DeviceID, err)
		} else {
			state.Dehydrated = true
		}
	}
	if secrets != nil && secrets.PasswordHash != "" && acct.generated {
		restored, err := im.Archive.PasswordRestored(u.UserID)
		if err != nil {
			return nil, err
		}
		if !restored {
			if err := im.addPendingPassword(acct.id, archive.PendingPassword{SourceUserID: u.UserID, Hash: secrets.PasswordHash, Scheme: secrets.PasswordScheme, Version: secrets.PasswordVersion}); err != nil {
				return nil, err
			}
		}
	}
	return job, save()
}

// importDevices keeps device IDs and maps old tokens, so the proxy keeps
// clients logged in.
func (im *Importer) importDevices(ctx context.Context, job *UserJob, secrets *archive.Secrets) error {
	if im.oldSessions == nil {
		var err error
		if im.oldSessions, err = im.Archive.Sessions(); err != nil {
			return err
		}
	}
	devices := slices.DeleteFunc(slices.Clone(job.User.Devices), func(d archive.Device) bool {
		return job.User.Dehydrated != nil && job.User.Dehydrated.DeviceID == d.ID
	})
	if secrets != nil {
		// Devices hidden from the device list (guests') are known from their tokens.
		ids := slices.Clone(secrets.Devices)
		for _, t := range secrets.Tokens {
			ids = append(ids, t.DeviceID)
		}
		for _, deviceID := range ids {
			if dh := job.User.Dehydrated; dh != nil && dh.DeviceID == deviceID {
				continue
			}
			if !slices.ContainsFunc(devices, func(d archive.Device) bool { return d.ID == deviceID }) {
				devices = append(devices, archive.Device{ID: deviceID})
			}
		}
	}
	for _, d := range devices {
		if job.state.LoggedOut[d.ID] {
			continue
		}
		token := job.state.DeviceTokens[d.ID]
		if job.state.Devices[d.ID] && token == "" {
			return fmt.Errorf("completed device %s/%s has no destination token", job.User.UserID, d.ID)
		}
		if token != "" {
			who, err := mx.WithToken(im.Dest, token).Whoami(ctx)
			if err == nil && (string(who.UserID) != job.acct.id || string(who.DeviceID) != d.ID) {
				return errors.New("saved device session belongs to a different user or device")
			}
			if err != nil {
				if !mx.IsCode(err, "M_UNKNOWN_TOKEN") {
					return err
				}
				if job.state.Devices[d.ID] {
					if err := im.keepLoggedOut(job, d.ID); err != nil {
						return err
					}
					continue
				}
				token = ""
			}
		}
		if token == "" {
			var err error
			service := im.Appservice
			if job.User.AppserviceID != "" {
				service = nil
				for _, b := range im.Bridges {
					if b.ID == job.User.AppserviceID {
						service = &Appservice{client: b.client}
						break
					}
				}
			}
			if service == nil || service.client == nil {
				return errors.New("device restoration requires its account's appservice registration")
			}
			token, err = service.Login(ctx, job.acct.id, d.ID, d.DisplayName)
			if err != nil {
				job.Report.fail("device", d.ID, err)
				continue
			}
			job.state.DeviceTokens[d.ID] = token
			if err := job.save(im.Archive); err != nil {
				return err
			}
		}
		body := map[string]any{}
		if len(d.Keys) > 0 {
			body["device_keys"] = d.Keys
		}
		if secrets != nil {
			// Unclaimed one-time keys let others start sessions right away.
			if otks := secrets.OneTimeKeys[d.ID]; len(otks) > 0 {
				body["one_time_keys"] = otks
			}
			if fallback := secrets.FallbackKeys[d.ID]; len(fallback) > 0 {
				body["fallback_keys"] = fallback
			}
		}
		if len(body) > 0 && !job.state.Devices[d.ID] {
			c := mx.WithToken(im.Dest, token)
			if _, err := c.MakeRequest(ctx, http.MethodPost, c.BuildClientURL("v3", "keys", "upload"), body, nil); err != nil {
				job.Report.fail("device_keys", d.ID, err)
				continue
			}
		}
		if secrets != nil {
			for _, t := range secrets.Tokens {
				if t.DeviceID == d.ID {
					im.oldSessions[t.Token] = archive.Session{UserID: job.acct.id, DeviceID: d.ID, Token: token, Refresh: t.Refresh, OAuth: t.OAuth}
				}
			}
		}
		if job.User.Guest {
			im.oldSessions[archive.GuestSessionKey(job.User.UserID)] = archive.Session{UserID: job.acct.id, DeviceID: d.ID, Token: token}
		}
		if err := im.Archive.WriteSessions(im.oldSessions); err != nil {
			return err
		}
		job.state.Devices[d.ID] = true
		if err := job.save(im.Archive); err != nil {
			return err
		}
	}
	return nil
}

// keepLoggedOut drops the old tokens of a device the user logged out after an
// earlier import.
func (im *Importer) keepLoggedOut(job *UserJob, deviceID string) error {
	slog.Info("device was logged out since the last import", "user", job.acct.id, "device", deviceID)
	maps.DeleteFunc(im.oldSessions, func(_ string, s archive.Session) bool {
		return s.UserID == job.acct.id && s.DeviceID == deviceID
	})
	if err := im.Archive.WriteSessions(im.oldSessions); err != nil {
		return err
	}
	if job.state.LoggedOut == nil {
		job.state.LoggedOut = map[string]bool{}
	}
	job.state.LoggedOut[deviceID] = true
	return job.save(im.Archive)
}

func (im *Importer) addPendingPassword(destID string, p archive.PendingPassword) error {
	if im.pending == nil {
		var err error
		if im.pending, err = im.Archive.PendingPasswords(); err != nil {
			return err
		}
	}
	im.pending[destID] = p
	return im.Archive.WritePendingPasswords(im.pending)
}

func (im *Importer) Close(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	slog.Info("closing migration sessions")
	for sourceUser, a := range im.sessions {
		if ctx.Err() != nil {
			slog.Warn("migration session cleanup interrupted", "err", ctx.Err())
			break
		}
		if !a.ephemeral {
			continue
		}
		migration, err := im.Archive.ReadMigrationSession(sourceUser)
		if err != nil || migration.DeviceID == "" || migration.DeviceID != string(a.client.DeviceID) || migration.Token != a.client.AccessToken {
			continue
		}
		if _, err := a.client.Logout(ctx); err != nil {
			slog.Warn("could not log out", "user", a.id, "err", err)
		}
	}
	im.sessions = nil
	if im.DestOAuth != nil {
		if err := im.DestOAuth.OAuthRevokeToken(ctx); err != nil {
			slog.Warn("could not log out", "err", err)
		}
	}
}

func (im *Importer) FinishUser(ctx context.Context, job *UserJob, src *Session) (*Report, error) {
	u, acct, state, rep := job.User, job.acct, job.state, job.Report
	save := func() error { return job.save(im.Archive) }
	if state.Status && (u.Deactivated || u.Locked || u.Suspended) {
		return rep, nil
	}
	if u.Deactivated {
		return rep, writeReport(im.Archive.UserDir(u.UserID), rep)
	}

	sameServer := job.sameServer()
	srcServer, destServer := mx.ServerName(u.UserID), mx.ServerName(acct.id)
	if src != nil && !sameServer {
		restoreJoinRules(ctx, src.Client, state.JoinRules, save, rep)
		changed := false
		for roomID, complete := range state.Rooms {
			if _, recreated := im.rooms[roomID]; !complete || recreated {
				continue
			}
			var member event.MemberEventContent
			err := acct.client.StateEvent(ctx, id.RoomID(roomID), event.StateMember, acct.id, &member)
			if err != nil && !mx.IsStatus(err, http.StatusNotFound) {
				return nil, fmt.Errorf("check membership in %s: %w", roomID, err)
			}
			if mx.IsStatus(err, http.StatusNotFound) {
				if _, leaveErr := acct.client.LeaveRoom(ctx, id.RoomID(roomID)); leaveErr != nil {
					return nil, fmt.Errorf("leave inconsistent room %s: %w", roomID, leaveErr)
				}
			}
			if err != nil || member.Membership != event.MembershipJoin {
				delete(state.Rooms, roomID)
				changed = true
			}
		}
		if changed {
			if err := save(); err != nil {
				return nil, err
			}
		}
	}
	mapID := func(userID string) string {
		switch {
		case userID == u.UserID:
			return acct.id
		case !sameServer && im.Migrated[userID] && mx.ServerName(userID) == srcServer:
			return mx.WithServer(userID, destServer)
		}
		return userID
	}

	importAccountData(ctx, acct.client, u, mapID, im.mapRoom, sameServer, state, rep)
	importPushRules(ctx, acct.client, u, mapID, im.mapRoom, state, rep)
	if err := save(); err != nil {
		return nil, err
	}
	if sameServer && len(u.Verified) > 0 && !state.Verified {
		if err := importVerifications(ctx, acct.client, u.Verified); err != nil {
			rep.fail("verifications", "", err)
		} else {
			state.Verified = true
		}
	}

	if im.members == nil {
		im.members = map[string][]destAccount{}
	}
	for i, r := range u.Rooms {
		progress.Count(ctx, "Rooms processed", i, len(u.Rooms))
		if im.roomLeftInArchive(r.RoomID) {
			rep.SkippedRooms = append(rep.SkippedRooms, r.RoomID)
			continue
		}
		if im.roomFailures[r.RoomID] {
			rep.fail("room", r.RoomID, errors.New("room history or state restoration is incomplete"))
			continue
		}
		before := len(rep.Failures)
		if newID, ok := im.rooms[r.RoomID]; ok {
			// Replayed room: membership was restored by FinalizeRoom.
			if !state.Rooms[r.RoomID] {
				for typ, content := range r.AccountData {
					if err := setRoomAccountData(ctx, acct.client, newID, typ, content); err != nil {
						rep.fail("room_account_data", newID+" "+typ, err)
					}
				}
				im.restoreReadMarker(ctx, acct, r, newID, rep)
				im.restoreRoomProfile(ctx, acct, u, r, newID, rep)
				state.Rooms[r.RoomID] = len(rep.Failures) == before
				if err := save(); err != nil {
					return nil, err
				}
			}
			rep.RoomsJoined++
			continue
		}
		if !state.Rooms[r.RoomID] {
			if src != nil && !sameServer {
				state.PowerPending[r.RoomID] = true
				if err := save(); err != nil {
					return nil, err
				}
			}
			if err := im.importRoom(ctx, job, r, src, rep); err != nil {
				rep.fail("join", r.RoomID, err)
				continue
			}
			if state.PowerPending[r.RoomID] {
				if src == nil {
					rep.fail("power_levels", r.RoomID, errors.New("rerun migrate with the source online to finish power transfer"))
				} else if err := transferPower(ctx, src.Client, r.RoomID, u.UserID, acct.id); err != nil {
					rep.fail("power_levels", r.RoomID, err)
				} else {
					delete(state.PowerPending, r.RoomID)
				}
			}
			im.restoreRoomDetails(ctx, acct, u, r, sameServer, rep)
			state.Rooms[r.RoomID] = len(rep.Failures) == before
			if err := save(); err != nil {
				return nil, err
			}
		} else if src != nil && !sameServer {
			if err := transferPower(ctx, src.Client, r.RoomID, u.UserID, acct.id); err != nil {
				rep.fail("power_levels", r.RoomID, err)
			}
		}
		rep.RoomsJoined++
		im.members[r.RoomID] = append(im.members[r.RoomID], acct)
	}
	progress.Count(ctx, "Rooms processed", len(u.Rooms), len(u.Rooms))

	if !state.KeysDone {
		kb, err := im.Archive.OpenKeyBackup(ctx, u.UserID)
		if err != nil {
			return nil, err
		}
		if kb != nil {
			err := importKeyBackup(ctx, acct.client, kb, state, save)
			closeErr := kb.Close()
			if err := errors.Join(err, closeErr); err != nil {
				rep.fail("key_backup", "", err)
			}
		}
	}

	if err := save(); err != nil {
		return nil, err
	}
	return rep, writeReport(im.Archive.UserDir(u.UserID), rep)
}

// Without a receipt, a private one at the marker clears the unread count.
// Continuwuity rejects private receipts on backfilled events, so they may be lost.
func (im *Importer) restoreReadMarker(ctx context.Context, acct destAccount, r archive.Room, roomID string, rep *Report) {
	mapEvent := func(eventID string) string {
		if _, omitted := im.omittedEvents[r.RoomID][eventID]; omitted {
			return ""
		}
		if events, ok := im.eventMaps[r.RoomID]; ok {
			return events[eventID]
		}
		return eventID
	}
	var marker struct {
		EventID string `json:"event_id"`
	}
	if raw, ok := r.AccountData["m.fully_read"]; ok {
		_ = json.Unmarshal(raw, &marker)
	}
	body := map[string]string{}
	private := mapEvent(r.PrivateReceipt)
	if im.SkipPrivateReceipts {
		private = ""
	}
	if eventID := mapEvent(marker.EventID); eventID != "" {
		body["m.fully_read"] = eventID
		if r.Receipt == "" && private == "" && !im.RequireLossless && !im.SkipPrivateReceipts {
			private = eventID
		}
	}
	if eventID := mapEvent(r.Receipt); eventID != "" {
		body["m.read"] = eventID
	}
	requests := []map[string]string{body}
	if private != "" {
		requests = append(requests, map[string]string{"m.read.private": private})
	}
	for _, b := range requests {
		if len(b) == 0 {
			continue
		}
		err := acct.client.SetReadMarkers(ctx, id.RoomID(roomID), b)
		// Not backfilled yet, or backfilled, which private receipts do not allow.
		if !im.RequireLossless && (mx.IsStatus(err, http.StatusNotFound) || mx.IsStatus(err, http.StatusBadRequest)) {
			slog.Debug("read marker not restored", "room", roomID, "err", err)
		} else if err != nil {
			rep.fail("read_marker", roomID, err)
		}
	}
}

// restoreRoomProfile restores a nickname or avatar the user only had in one room.
func (im *Importer) restoreRoomProfile(ctx context.Context, acct destAccount, u *archive.User, r archive.Room, roomID string, rep *Report) {
	var member, current struct {
		DisplayName string `json:"displayname"`
		AvatarURL   string `json:"avatar_url"`
	}
	if len(r.Member) == 0 || json.Unmarshal(r.Member, &member) != nil ||
		(member.DisplayName == u.DisplayName && member.AvatarURL == u.AvatarURL) {
		return
	}
	if n, ok := im.media[member.AvatarURL]; ok {
		member.AvatarURL = n
	}
	// Replayed memberships already carry it.
	if err := acct.client.StateEvent(ctx, id.RoomID(roomID), event.StateMember, acct.id, &current); err == nil && current == member {
		return
	}
	body := map[string]any{"membership": "join", "displayname": member.DisplayName}
	if member.AvatarURL != "" {
		body["avatar_url"] = member.AvatarURL
	}
	if _, err := acct.client.SendStateEvent(ctx, id.RoomID(roomID), event.StateMember, acct.id, body); err != nil {
		rep.fail("room_profile", roomID, err)
	}
}

func (im *Importer) restoreRoomDetails(ctx context.Context, acct destAccount, u *archive.User, r archive.Room, sameServer bool, rep *Report) {
	im.restoreReadMarker(ctx, acct, r, r.RoomID, rep)
	im.restoreRoomProfile(ctx, acct, u, r, r.RoomID, rep)

	if im.aliases == nil {
		im.aliases, im.published = map[string]bool{}, map[string]bool{}
	}
	for _, alias := range r.Aliases {
		if !sameServer {
			alias = mx.WithServer(alias, mx.ServerName(acct.id))
		}
		if im.aliases[alias] {
			continue
		}
		_, err := acct.client.CreateAlias(ctx, id.RoomAlias(alias), id.RoomID(r.RoomID))
		if err != nil && !mx.IsStatus(err, http.StatusConflict) {
			rep.fail("alias", alias, err)
			continue
		}
		im.aliases[alias] = true
	}

	if r.Public && !im.published[r.RoomID] {
		err := publishRoom(ctx, acct.client, r.RoomID)
		if err != nil && im.Admin != nil {
			err = publishRoom(ctx, im.Admin.client, r.RoomID)
		}
		if err != nil {
			rep.fail("directory", r.RoomID, err)
		} else {
			im.published[r.RoomID] = true
		}
	}
}

func (im *Importer) importPushers(ctx context.Context, job *UserJob, pushers []archive.Pusher) {
	tokens := maps.Clone(job.state.DeviceTokens)
	if tokens == nil {
		tokens = map[string]string{}
	}
	for _, s := range im.oldSessions {
		if s.UserID == job.acct.id {
			tokens[s.DeviceID] = s.Token
		}
	}
	for _, p := range pushers {
		if job.state.LoggedOut[p.DeviceID] {
			continue
		}
		token, ok := tokens[p.DeviceID]
		if !ok {
			job.Report.fail("pusher", p.DeviceID, errors.New("its device was not migrated"))
			continue
		}
		var pusher mautrix.Pusher
		if err := json.Unmarshal(p.Body, &pusher); err != nil {
			job.Report.fail("pusher", p.DeviceID, err)
			continue
		}
		pusher.Append = true
		if err := mx.WithToken(im.Dest, token).SetPusher(ctx, &pusher); err != nil {
			job.Report.fail("pusher", p.DeviceID, err)
		}
	}
}

// LinkSSO needs OIDC, which disables the logins the import relies on, so it
// runs as a separate step.
func LinkSSO(ctx context.Context, a *archive.Archive, admin *ContinuwuityAdmin) (int, []Failure) {
	users, err := a.Users()
	if err != nil {
		return 0, []Failure{{Step: "sso", Error: err.Error()}}
	}
	var linked int
	var failures []Failure
	for _, u := range users {
		if len(u.ExternalIDs) == 0 {
			continue
		}
		state, err := a.ReadImportState(u.UserID)
		if err != nil {
			failures = append(failures, Failure{Step: "sso", Target: u.UserID, Error: err.Error()})
			continue
		}
		if state.DestUserID == "" {
			failures = append(failures, Failure{Step: "sso", Target: u.UserID, Error: "user was not imported"})
			continue
		}
		if state.SSO {
			continue
		}
		ok := true
		for _, ext := range u.ExternalIDs {
			// Continuwuity splits commands on whitespace, without quoting.
			if ext.ExternalID == "" || strings.HasPrefix(ext.ExternalID, "-") || strings.ContainsFunc(ext.ExternalID, unicode.IsSpace) {
				failures = append(failures, Failure{Step: "sso", Target: ext.AuthProvider + " " + ext.ExternalID, Error: "this SSO ID cannot be passed in an admin command"})
				ok = false
				continue
			}
			if _, err := admin.Run(ctx, "!admin oidc link "+state.DestUserID+" "+ext.ExternalID); err != nil {
				failures = append(failures, Failure{Step: "sso", Target: ext.AuthProvider + " " + ext.ExternalID, Error: err.Error()})
				ok = false
			}
		}
		if ok {
			state.SSO = true
			linked++
			if err := a.WriteImportState(u.UserID, state); err != nil {
				failures = append(failures, Failure{Step: "sso", Target: u.UserID, Error: err.Error()})
			}
		}
	}
	return linked, failures
}

// RestoreInvites resends invites through migrated accounts or their bridges.
func (im *Importer) RestoreInvites(ctx context.Context, users []*archive.User) []Failure {
	var failures []Failure
	for _, u := range users {
		if ctx.Err() != nil {
			break
		}
		acct, ok := im.sessions[u.UserID]
		if !ok || len(u.Invites) == 0 {
			continue
		}
		state, err := im.Archive.ReadImportState(u.UserID)
		if err != nil {
			failures = append(failures, Failure{Step: "invite", Error: err.Error()})
			continue
		}
		if state.Invites == nil {
			state.Invites = map[string]bool{}
		}
		for _, inv := range u.Invites {
			if ctx.Err() != nil {
				return failures
			}
			if im.roomLeftInArchive(inv.RoomID) {
				continue
			}
			if _, replayed := im.rooms[inv.RoomID]; replayed || state.Invites[inv.RoomID] {
				continue
			}
			inviter, ok := im.sessions[inv.Inviter]
			client := inviter.client
			var err error
			if !ok && im.bridgeOwner(inv.Inviter) != nil {
				client, err = im.localSender(ctx, inv.Inviter)
			} else if !ok {
				err = errors.New("inviter was not migrated; bridge accounts need --appservice-registration")
			}
			if err == nil {
				var member event.MemberEventContent
				_ = client.StateEvent(ctx, id.RoomID(inv.RoomID), event.StateMember, acct.id, &member)
				if member.Membership != event.MembershipInvite && member.Membership != event.MembershipJoin {
					_, err = client.InviteUser(ctx, id.RoomID(inv.RoomID), &mautrix.ReqInviteUser{UserID: id.UserID(acct.id)})
				}
			}
			if ctx.Err() != nil {
				return failures
			}
			if err != nil {
				failures = append(failures, Failure{Step: "invite", Target: inv.RoomID,
					Error: fmt.Sprintf("pending invite from %s to %s not restored: %v", inv.Inviter, acct.id, err)})
				continue
			}
			state.Invites[inv.RoomID] = true
			if err := im.Archive.WriteImportState(u.UserID, state); err != nil {
				failures = append(failures, Failure{Step: "invite", Target: inv.RoomID, Error: err.Error()})
			}
		}
	}
	return failures
}

func (im *Importer) RestoreKnocks(ctx context.Context, users []*archive.User) []Failure {
	var failures []Failure
	for _, u := range users {
		if ctx.Err() != nil {
			break
		}
		acct, ok := im.sessions[u.UserID]
		if !ok || len(u.Knocks) == 0 {
			continue
		}
		state, err := im.Archive.ReadImportState(u.UserID)
		if err != nil {
			failures = append(failures, Failure{Step: "knock", Error: err.Error()})
			continue
		}
		if state.Knocks == nil {
			state.Knocks = map[string]bool{}
		}
		for _, k := range u.Knocks {
			if ctx.Err() != nil {
				return failures
			}
			if im.roomLeftInArchive(k.RoomID) {
				continue
			}
			if _, replayed := im.rooms[k.RoomID]; replayed || state.Knocks[k.RoomID] {
				continue
			}
			via := k.Via
			if server := mx.ServerName(u.UserID); server != mx.ServerName(acct.id) {
				via = append([]string{server}, via...)
			}
			if _, err := acct.client.KnockRoom(ctx, k.RoomID, &mautrix.ReqKnockRoom{Via: via, Reason: k.Reason}); err != nil {
				if ctx.Err() != nil {
					return failures
				}
				failures = append(failures, Failure{Step: "knock", Target: k.RoomID,
					Error: fmt.Sprintf("pending knock of %s not restored: %v", acct.id, err)})
				continue
			}
			state.Knocks[k.RoomID] = true
			if err := im.Archive.WriteImportState(u.UserID, state); err != nil {
				failures = append(failures, Failure{Step: "knock", Target: k.RoomID, Error: err.Error()})
			}
		}
	}
	return failures
}

// ApplyStatus runs last: deactivated, locked or suspended accounts can no
// longer act.
func (im *Importer) ApplyStatus(ctx context.Context, users []*archive.User) []Failure {
	var failures []Failure
	fail := func(step, target string, err error) {
		slog.Warn("step failed", "step", step, "target", target, "err", err)
		failures = append(failures, Failure{Step: step, Target: target, Error: err.Error()})
	}
	for _, u := range users {
		state, err := im.Archive.ReadImportState(u.UserID)
		if err != nil {
			fail("status", u.UserID, err)
			continue
		}
		if state.Status || state.DestUserID == "" {
			continue
		}
		userID := state.DestUserID
		var cmds []string
		if u.Deactivated {
			if im.Admin == nil {
				acct, ok := im.sessions[u.UserID]
				if !ok || acct.password == "" {
					fail("deactivate", userID, errors.New("requires --to-admin-token"))
					continue
				}
				if err := mx.DoWithPassword(ctx, acct.client, http.MethodPost, acct.client.BuildClientURL("v3", "account", "deactivate"), map[string]any{"erase": false}, userID, acct.password); err != nil {
					fail("deactivate", userID, err)
					continue
				}
			} else {
				cmds = append(cmds, "!admin users deactivate --no-leave-rooms "+userID)
			}
			delete(im.sessions, u.UserID)
		} else {
			if u.Locked {
				cmds = append(cmds, "!admin users lock "+userID)
			}
			if u.Suspended {
				cmds = append(cmds, "!admin users suspend "+userID)
			}
		}
		if len(cmds) > 0 && im.Admin == nil {
			fail("status", userID, errors.New("requires --to-admin-token"))
			continue
		}
		ok := true
		for _, c := range cmds {
			if _, err := im.Admin.Run(ctx, c); err != nil {
				fail("status", userID, err)
				ok = false
			}
		}
		if ok {
			state.Status = true
			if err := im.Archive.WriteImportState(u.UserID, state); err != nil {
				fail("status", userID, err)
			}
		}
	}
	if im.Admin != nil {
		for _, g := range slices.Sorted(maps.Keys(im.ghosts)) {
			if _, err := im.Admin.Run(ctx, "!admin users deactivate --no-leave-rooms "+g); err != nil && !strings.Contains(err.Error(), "already deactivated") {
				fail("deactivate", g, err)
			}
		}
	}
	return failures
}

func (im *Importer) addMedia(m map[string]string) {
	if im.media == nil {
		im.media = map[string]string{}
	}
	maps.Copy(im.media, m)
}

func (im *Importer) destSession(ctx context.Context, u *archive.User) (destAccount, error) {
	if a, ok := im.sessions[u.UserID]; ok {
		return a, nil
	}
	if u.AppserviceID != "" {
		a, err := im.bridgeAccount(ctx, u)
		if err != nil {
			return destAccount{}, err
		}
		if im.sessions == nil {
			im.sessions = map[string]destAccount{}
		}
		im.sessions[u.UserID] = a
		return a, nil
	}
	c, password, err := im.login(ctx, u)
	if err != nil {
		return destAccount{}, err
	}
	if im.sessions == nil {
		im.sessions = map[string]destAccount{}
	}
	a := destAccount{
		id: string(c.UserID), client: c, password: password,
		generated: im.DestPassword == "" && im.DestToken == "" && !u.Guest && !u.Passwordless && !(u.Deactivated && im.DeactivatedIDOnly),
		ephemeral: im.DestToken == "",
	}
	im.sessions[u.UserID] = a
	return a, nil
}

// login also returns the account's password, when known.
func (im *Importer) login(ctx context.Context, u *archive.User) (*mautrix.Client, string, error) {
	if im.DestToken != "" {
		c := im.DestOAuth
		if c == nil {
			c = mx.WithToken(im.Dest, im.DestToken)
		}
		who, err := c.Whoami(ctx)
		if err != nil {
			return nil, "", err
		}
		c.UserID, c.DeviceID = who.UserID, who.DeviceID
		return c, "", nil
	}
	migration, err := im.migrationSession(ctx, u)
	if err != nil {
		return nil, "", err
	}
	if migration.Legacy {
		c, password, err := im.resumeLegacyPassword(ctx, u, migration)
		if err != nil || c != nil {
			return c, password, err
		}
	}
	if migration.Token != "" {
		c := mx.WithToken(im.Dest, migration.Token)
		who, err := c.Whoami(ctx)
		if err == nil {
			if string(who.UserID) != migration.UserID || string(who.DeviceID) != migration.DeviceID {
				return nil, "", errors.New("migration session belongs to a different user or device")
			}
			c.UserID, c.DeviceID = who.UserID, who.DeviceID
			password := im.DestPassword
			if password == "" && !u.Passwordless && !u.Guest {
				credentials, err := im.Archive.Credentials()
				if err != nil {
					return nil, "", err
				}
				password = credentials[u.UserID].Password
			}
			return c, password, nil
		}
		if !mx.IsCode(err, "M_UNKNOWN_TOKEN") {
			return nil, "", err
		}
	}
	if u.Guest || u.Passwordless || u.Deactivated && im.DeactivatedIDOnly || migration.Owned && im.Appservice != nil {
		return im.guestLoginSession(ctx, u, migration)
	}

	localpart := mx.Localpart(u.UserID)
	password := im.DestPassword
	if password == "" {
		creds, err := im.Archive.Credentials()
		if err != nil {
			return nil, "", err
		}
		password = creds[u.UserID].Password
	}
	if password != "" {
		c, err := mx.LoginDevice(ctx, im.Dest, localpart, password, migration.DeviceID)
		if err == nil {
			return im.saveMigrationSession(u, migration, c, password)
		}
		if status := mx.Status(err); status == 0 || status >= 500 {
			return nil, "", err
		}
	}

	generated := password == ""
	if generated {
		password = rand.Text()
		cred := archive.Credential{SourceUserID: u.UserID, Password: password}
		if err := im.Archive.AddCredential(cred); err != nil {
			return nil, "", err
		}
	}
	c, err := mx.RegisterDevice(ctx, im.registrationClient(), localpart, password, im.RegistrationToken, migration.DeviceID)
	if mx.IsCode(err, "M_USER_IN_USE") {
		return nil, "", fmt.Errorf("%s already exists on the destination; run exowodus recover-login --user %s with its destination password, then rerun import", localpart, u.UserID)
	}
	if err != nil {
		return nil, "", err
	}
	return im.saveMigrationSession(u, migration, c, password)
}

func (im *Importer) guestLoginSession(ctx context.Context, u *archive.User, migration *archive.MigrationSession) (*mautrix.Client, string, error) {
	if im.Appservice == nil {
		return nil, "", errors.New("passwordless accounts require --to-admin-token")
	}
	userID := mx.WithServer(u.UserID, mx.ServerName(im.Appservice.Bot))
	if !migration.Owned {
		if err := registerNewAppserviceUser(ctx, im.Appservice.client, userID); err != nil {
			if mx.IsCode(err, "M_USER_IN_USE") {
				return nil, "", fmt.Errorf("%s already exists without an authenticated import checkpoint; refusing to take ownership; if an earlier import created it, explicitly pass --adopt-existing-user %s", userID, userID)
			}
			return nil, "", fmt.Errorf("recreate passwordless account %s: %w", u.UserID, err)
		}
		migration.UserID, migration.Owned = userID, true
		if err := im.Archive.WriteMigrationSession(u.UserID, migration); err != nil {
			return nil, "", err
		}
	} else if migration.UserID != userID {
		return nil, "", errors.New("migration account belongs to a different destination")
	}
	token, err := im.Appservice.Login(ctx, userID, migration.DeviceID, "exowodus")
	if err != nil {
		return nil, "", err
	}
	c := mx.WithToken(im.Dest, token)
	c.UserID, c.DeviceID = id.UserID(userID), id.DeviceID(migration.DeviceID)
	return im.saveMigrationSession(u, migration, c, "")
}

// applyOnce sets a value unless an earlier run did, as the user may have
// changed it since.
func applyOnce(state *archive.ImportState, rep *Report, step, target string, value any, set func() error) {
	raw, err := json.Marshal(value)
	if err != nil {
		rep.fail(step, target, err)
		return
	}
	key, sum := step+" "+target, fmt.Sprintf("%x", sha256.Sum256(raw))
	previous, known := state.Applied[key]
	// Those versions did not record what they applied.
	restored := !known && rep.earlier != nil && !slices.ContainsFunc(rep.earlier.Failures, func(f Failure) bool { return f.Step == step })
	if previous != sum && !restored {
		if err := set(); err != nil {
			rep.fail(step, target, err)
			return
		}
	}
	if state.Applied == nil {
		state.Applied = map[string]string{}
	}
	state.Applied[key] = sum
}

func importProfile(ctx context.Context, dest *mautrix.Client, u *archive.User, state *archive.ImportState, rep *Report) {
	if u.DisplayName != "" {
		applyOnce(state, rep, "displayname", "", u.DisplayName, func() error { return dest.SetDisplayName(ctx, u.DisplayName) })
	}
	for key, value := range u.ProfileFields {
		dec := json.NewDecoder(bytes.NewReader(value))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			rep.fail("profile", key, err)
			continue
		}
		v = rewriteMXC(v, state.Media)
		applyOnce(state, rep, "profile", key, v, func() error { return dest.SetProfileField(ctx, key, v) })
	}
	if u.StatusMsg != "" {
		applyOnce(state, rep, "status_msg", "", u.StatusMsg, func() error {
			return dest.SetPresence(ctx, mautrix.ReqPresence{Presence: event.PresenceOffline, StatusMsg: u.StatusMsg})
		})
	}
	if u.AvatarURL == "" {
		return
	}
	mxc, ok := state.Media[u.AvatarURL]
	if !ok {
		server, _, err := mx.ParseMXC(u.AvatarURL)
		if err != nil {
			rep.fail("avatar", u.AvatarURL, err)
			return
		}
		if server == mx.ServerName(u.UserID) {
			rep.fail("avatar", u.AvatarURL, errors.New("local avatar media was not uploaded"))
			return
		}
		mxc = u.AvatarURL
	}
	applyOnce(state, rep, "avatar", u.AvatarURL, mxc, func() error {
		uri, err := id.ParseContentURI(mxc)
		if err != nil {
			return err
		}
		return dest.SetAvatarURL(ctx, uri)
	})
}

func importAccountData(ctx context.Context, dest *mautrix.Client, u *archive.User, mapID, mapRoom func(string) string, keepIdentity bool, state *archive.ImportState, rep *Report) {
	for typ, content := range u.AccountData {
		out, ok, err := transformAccountData(typ, content, mapID, mapRoom, keepIdentity)
		if err != nil {
			rep.fail("account_data", typ, err)
			continue
		}
		if !ok {
			continue
		}
		applyOnce(state, rep, "account_data", typ, out, func() error { return dest.SetAccountData(ctx, typ, out) })
	}
}

func importPushRules(ctx context.Context, dest *mautrix.Client, u *archive.User, mapID, mapRoom func(string) string, state *archive.ImportState, rep *Report) {
	ops, err := pushRuleOps(u.PushRules, mapID, mapRoom)
	if err != nil {
		rep.fail("push_rules", "", err)
		return
	}
	applyOnce(state, rep, "push_rules", "", ops, func() error { return applyPushRules(ctx, dest, ops) })
}

func applyPushRules(ctx context.Context, dest *mautrix.Client, ops []putOp) error {
	// Each rule follows the last one created, so one rejected rule does not
	// leave later rules of its kind without a position.
	created := map[string]string{}
	failed := map[string]bool{}
	var errs []error
	for _, op := range ops {
		if failed[op.Rule] {
			continue
		}
		if prev := created[op.Kind]; op.Create && prev != "" {
			op.Query = url.Values{"after": {prev}}
		}
		u := op.url(dest)
		_, err := dest.MakeRequest(ctx, http.MethodPut, u, op.Body, nil)
		if err != nil && (!op.Optional || !mx.IsStatus(err, http.StatusNotFound)) {
			errs = append(errs, fmt.Errorf("%s: %w", u, err))
			if op.Create {
				failed[op.Rule] = true
			}
			continue
		}
		if op.Create {
			created[op.Kind] = op.Rule
		}
	}
	return errors.Join(errs...)
}

// importRoom is invited by the old account, else by a migrated member already
// in the room.
func (im *Importer) importRoom(ctx context.Context, job *UserJob, r archive.Room, src *Session, rep *Report) error {
	dest, destID, srcID, sameServer := job.acct.client, job.acct.id, job.User.UserID, job.sameServer()
	via := r.Via
	if !sameServer {
		via = append([]string{mx.ServerName(srcID)}, via...)
	}
	if len(via) == 0 {
		return errors.New("no other server participates in this room; export with --from-admin-token and import with --to-admin-token to recreate it")
	}

	live := src != nil && !sameServer
	invite := func(c *mautrix.Client) error {
		_, err := c.InviteUser(ctx, id.RoomID(r.RoomID), &mautrix.ReqInviteUser{UserID: id.UserID(destID)})
		return err
	}
	var inviteErrs []error
	invited := false
	if live {
		err := invite(src.Client)
		invited = err == nil
		inviteErrs = append(inviteErrs, err)
	}
	if members := im.members[r.RoomID]; !invited && len(members) > 0 {
		inviter, err := im.roomInviter(ctx, r.RoomID, members)
		if err == nil {
			err = invite(inviter.client)
		}
		invited = err == nil
		inviteErrs = append(inviteErrs, err)
	}

	join := func() error {
		_, err := dest.JoinRoom(ctx, r.RoomID, &mautrix.ReqJoinRoom{Via: via})
		return err
	}
	err := join()
	if err != nil && live && !invited {
		slog.Warn("could not invite or join", "room", r.RoomID, "invite_err", errors.Join(inviteErrs...), "join_err", err)
		err = withPublicJoinRule(ctx, src.Client, r.RoomID, job.state.JoinRules, func() error { return job.save(im.Archive) }, join)
	}
	if err != nil {
		if ie := errors.Join(inviteErrs...); ie != nil && !invited {
			return fmt.Errorf("%w (invite: %v)", err, ie)
		}
		return err
	}

	for typ, content := range r.AccountData {
		if err := setRoomAccountData(ctx, dest, r.RoomID, typ, content); err != nil {
			rep.fail("room_account_data", r.RoomID+" "+typ, err)
		}
	}
	return nil
}

// roomInviter returns the member with the most power: if it cannot invite, no
// other member can.
func (im *Importer) roomInviter(ctx context.Context, roomID string, members []destAccount) (destAccount, error) {
	power, ok := im.power[roomID]
	if !ok {
		power = &event.PowerLevelsEventContent{}
		c := members[0].client
		if err := c.StateEvent(ctx, id.RoomID(roomID), event.StatePowerLevels, "", power); err != nil && !errors.Is(err, mautrix.MNotFound) {
			return destAccount{}, fmt.Errorf("read power levels: %w", err)
		}
		// Creators have power outside the power levels from room version 12.
		create, err := c.FullStateEvent(ctx, id.RoomID(roomID), event.StateCreate, "")
		if err != nil {
			return destAccount{}, fmt.Errorf("read room creator: %w", err)
		}
		power.CreateEvent = create
		if im.power == nil {
			im.power = map[string]*event.PowerLevelsEventContent{}
		}
		im.power[roomID] = power
	}
	best := members[0]
	for _, m := range members[1:] {
		if power.GetUserLevel(id.UserID(m.id)) > power.GetUserLevel(id.UserID(best.id)) {
			best = m
		}
	}
	return best, nil
}

func setRoomAccountData(ctx context.Context, dest *mautrix.Client, roomID, typ string, content json.RawMessage) error {
	switch typ {
	case "m.fully_read":
		return nil
	case "m.tag":
		var tags struct {
			Tags map[event.RoomTag]json.RawMessage `json:"tags"`
		}
		if err := json.Unmarshal(content, &tags); err != nil {
			return err
		}
		for tag, v := range tags.Tags {
			if err := dest.AddTagWithCustomData(ctx, id.RoomID(roomID), tag, v); err != nil {
				return err
			}
		}
		return nil
	}
	return dest.SetRoomAccountData(ctx, id.RoomID(roomID), typ, content)
}

func publishRoom(ctx context.Context, c *mautrix.Client, roomID string) error {
	body := map[string]string{"visibility": "public"}
	_, err := c.MakeRequest(ctx, http.MethodPut, c.BuildClientURL("v3", "directory", "list", "room", roomID), body, nil)
	return err
}

// withPublicJoinRule opens the room while fn runs: Continuwuity rejects
// Synapse's federated invites, which carry stripped invite_room_state. The
// original rule stays in rules until it is restored.
func withPublicJoinRule(ctx context.Context, src *mautrix.Client, roomID string, rules map[string]json.RawMessage, save, fn func() error) error {
	if _, opened := rules[roomID]; !opened {
		original, rule, err := joinRule(ctx, src, roomID)
		if err != nil {
			return err
		}
		if rule == "public" {
			return fn()
		}
		slog.Warn("opening room temporarily", "room", roomID)
		rules[roomID] = original
		if err := save(); err != nil {
			return err
		}
	}
	_, err := src.SendStateEvent(ctx, id.RoomID(roomID), event.StateJoinRules, "", map[string]string{"join_rule": "public"})
	if status := mx.Status(err); status >= 400 && status < 500 {
		delete(rules, roomID)
		return errors.Join(fmt.Errorf("open room: %w", err), save())
	}
	if err != nil {
		// The room may be open even though the response was lost.
		err = fmt.Errorf("open room: %w", err)
	} else {
		err = fn()
	}
	return errors.Join(err, restoreJoinRule(ctx, src, roomID, rules, save))
}

func joinRule(ctx context.Context, src *mautrix.Client, roomID string) (json.RawMessage, string, error) {
	var raw json.RawMessage
	if err := src.StateEvent(ctx, id.RoomID(roomID), event.StateJoinRules, "", &raw); err != nil {
		return nil, "", fmt.Errorf("read join rules: %w", err)
	}
	var content struct {
		JoinRule string `json:"join_rule"`
	}
	err := json.Unmarshal(raw, &content)
	return raw, content.JoinRule, err
}

func restoreJoinRule(ctx context.Context, src *mautrix.Client, roomID string, rules map[string]json.RawMessage, save func() error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if _, err := src.SendStateEvent(ctx, id.RoomID(roomID), event.StateJoinRules, "", rules[roomID]); err != nil {
		return fmt.Errorf("room may still be public; restore join rules to %s: %w", rules[roomID], err)
	}
	delete(rules, roomID)
	return save()
}

// restoreJoinRules closes rooms an interrupted run left public.
func restoreJoinRules(ctx context.Context, src *mautrix.Client, rules map[string]json.RawMessage, save func() error, rep *Report) {
	for _, roomID := range slices.Sorted(maps.Keys(rules)) {
		_, rule, err := joinRule(ctx, src, roomID)
		if err == nil && rule == "public" {
			err = restoreJoinRule(ctx, src, roomID, rules, save)
		} else if err == nil {
			delete(rules, roomID)
			err = save()
		}
		if err != nil {
			rep.fail("join_rules", roomID, err)
		}
	}
}

func transferPower(ctx context.Context, src *mautrix.Client, roomID, oldID, newID string) error {
	room := id.RoomID(roomID)
	var raw json.RawMessage
	if err := src.StateEvent(ctx, room, event.StatePowerLevels, "", &raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var content map[string]any
	if err := dec.Decode(&content); err != nil {
		return err
	}
	if !raisePower(content, oldID, newID) {
		state, err := src.StateAsArray(ctx, room)
		if err != nil {
			return fmt.Errorf("read room state: %w", err)
		}
		if !isV12Creator(state, oldID) || !grantPower(content, newID, creatorPower) {
			return nil
		}
	}
	_, err := src.SendStateEvent(ctx, room, event.StatePowerLevels, "", content)
	return err
}

func readReport(dir string) (*Report, error) {
	data, err := os.ReadFile(filepath.Join(dir, "import-report.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rep := &Report{}
	return rep, json.Unmarshal(data, rep)
}

func writeReport(dir string, rep *Report) error {
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "import-report.json"), data, 0o600)
}

func AdminHint(destID string) string {
	return "!admin users make-user-admin " + destID
}

func failuresError(failures []Failure) error {
	errs := make([]error, 0, len(failures))
	for _, f := range failures {
		errs = append(errs, fmt.Errorf("%s %s: %s", f.Step, f.Target, f.Error))
	}
	return errors.Join(errs...)
}
