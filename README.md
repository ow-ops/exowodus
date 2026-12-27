# exowodus

Migrate a Matrix homeserver from Synapse or Tuwunel to [Continuwuity](https://continuwuity.org),
or move a single account from any homeserver (including matrix.org). Continuwuity
itself is not modified.

## Build

Prebuilt binaries for Linux, macOS and Windows, with a `SHA256SUMS` file, are
attached to each release.

To build from source, you need Go 1.27:

```sh
go build -o exowodus .
```

`EXOWODUS_*` environment variables take precedence over the older `EXODUS_*`
names, which remain supported. The default archive is `exowodus-archive`; an
existing `exodus-archive` is reused when the new directory is absent. Use
`--archive` to select another directory.

All commands show an inline terminal display with the current step, elapsed
time, batch counts and transfer progress. HTTP waits show the request path and
attempt number. Redirected output uses plain logs; `--progress plain` disables
the display explicitly, and `--progress tty` forces it. `--verbose` keeps
request details and logs in scrollback. `NO_COLOR` disables colors.

Verification export shows batch and user counts. Each key-query batch allows
three attempts within two minutes, with 45-second HTTP and 10-second remote-key
timeouts. Retries use jittered backoff and respect rate-limit delays. Partial
federation failures retry only affected users. Unreachable peers leave recorded
verification warnings; cached keys are kept and other batches continue. Required
account keys and `--require-lossless` exports still fail on unresolved lookups.

## Before you start

1. On a fresh Continuwuity, create **your own admin account first**: the first
   account created becomes the server admin.
2. Issue a registration token with `!admin token issue`.
3. Pass the admin's access token (not the registration token) as
   `--to-admin-token`. Get one by logging in:

   ```sh
   curl -s -X POST http://localhost:8008/_matrix/client/v3/login \
     -H 'Content-Type: application/json' \
     -d '{"type":"m.login.password","identifier":{"type":"m.id.user","user":"admin"},"password":"..."}'
   ```

   It is needed for admin rights, account statuses, emails, recreated rooms,
   devices, bridges and server state. exowodus temporarily registers an
   `exodus` appservice through the admin room and removes it when the import
   ends.

Good to know:

- **Retry failed steps with the same archive and destination.** Commands exit
  nonzero on failure. Check
  `exowodus-archive/import-report.json` and the per-user reports under
  `exowodus-archive/users/*/import-report.json` before cutover.
- **Incomplete exports cannot be imported.** Check
  `exowodus-archive/export-report.json` and rerun `export`. Media download
  failures also fail the export. Pass `--skip-missing-media` to migrate
  accounts while omitting source media that returns HTTP 404.
  Remote media is always skipped; local uploads are exported.
- **`export --jobs N`** exports N accounts or rooms at once. More jobs use
  more memory.
- **The archive is sensitive.** It holds account data, encrypted key backups,
  password hashes, access tokens and generated passwords. Keep it safe, and
  retain it while you run the proxy or need archive-only room history.
- **Secrets can be passed as environment variables** instead of flags:

  | Variable                           | Flag                        |
  | ---------------------------------- | --------------------------- |
  | `EXOWODUS_FROM_TOKEN`              | `--from-token`              |
  | `EXOWODUS_FROM_PASSWORD`           | `--from-password`           |
  | `EXOWODUS_FROM_ADMIN_TOKEN`        | `--from-admin-token`        |
  | `EXOWODUS_FROM_MAS_TOKEN`          | `--from-mas-token`          |
  | `EXOWODUS_FROM_MAS_CLIENT_ID`      | `--from-mas-client-id`      |
  | `EXOWODUS_FROM_MAS_CLIENT_SECRET`  | `--from-mas-client-secret`  |
  | `EXOWODUS_SYNAPSE_DB`              | `--synapse-db`              |
  | `EXOWODUS_MAS_DB`                  | `--mas-db`                  |
  | `EXOWODUS_TO_TOKEN`                | `--to-token`                |
  | `EXOWODUS_TO_PASSWORD`             | `--to-password`             |
  | `EXOWODUS_TO_ADMIN_TOKEN`          | `--to-admin-token`          |
  | `EXOWODUS_REGISTRATION_TOKEN`      | `--registration-token`      |
  | `EXOWODUS_SYNAPSE_PASSWORD_PEPPER` | `--synapse-password-pepper` |
  | `EXOWODUS_SYNAPSE_MACAROON_SECRET` | `--synapse-macaroon-secret` |

## Usage

If Continuwuity listens on a Unix socket, pass its absolute path as
`unix:///run/continuwuity/continuwuity.sock` to `--to` and `proxy --upstream`.
Exowodus needs read and write access to the socket.

### Taking the source offline for migration

Keep the homeserver running for Exowodus, but prevent new messages and account
changes during the migration:

1. Make your public proxy return `503 Service Unavailable` for both client and
   federation requests. Without a proxy, block public access at the firewall.
2. Set `SOURCE_URL` to the homeserver's internal address. For example,
   `SOURCE_URL=http://127.0.0.1:8008` if it listens there and Exowodus runs on the
   same host. Keep bridges connected until the next step is done.
3. Let bridges finish processing queued messages, then stop their services or
   containers, for example with `docker compose stop <bridge-service>`.
   They can still bring in messages from Telegram or Discord while Matrix apps
   are disconnected.
4. Back up the database and media, then export. Keep public access closed and
   bridges stopped until migration is complete. Point the proxy and bridges at
   the destination before reopening access and restarting them.

### Migrating from Tuwunel

Keep the same `server_name` to preserve message IDs, encrypted history and logins.

1. [Take the source offline for migration](#taking-the-source-offline-for-migration).
2. Back up the database and media, then [prepare the database export](docs/tuwunel.md).
3. Export, stop Tuwunel, and start Continuwuity with the same `server_name`.
4. [Configure the relay](#relay---relay-name) and import.
5. Stop Continuwuity, run `exowodus finish` to restore the signing key, media and
   logins, then start it again. Use [the proxy](#the-proxy) for sessions
   `finish` reports it could not restore and for pending deliveries.

```sh
exowodus export --from "$SOURCE_URL" --from-type tuwunel \
  --from-admin-token "$ADMIN" --all-users --tuwunel-dump ./tuwunel-dump

# Stop Tuwunel and start Continuwuity with the same server_name.
exowodus import --to http://continuwuity:8008 --to-admin-token "$CADMIN" \
  --registration-token "$REG" --relay-name relay.example.net

# Stop Continuwuity.
exowodus finish --database /path/to/continuwuity-database --ldb /absolute/path/to/ldb
# Start Continuwuity.
```

Some Tuwunel data, including certain read receipts, cannot be restored in stock
Continuwuity and blocks import. Check the
[limitations](docs/tuwunel.md#original-events-and-strict-cutover-checks) before
cutover. Retry failed steps with the same archive; see `import-report.json`.

To resume an interrupted whole-server Tuwunel export, rerun the same export
command with the same archive and unchanged dump. Leave public access closed
and bridges stopped between attempts.
Completed accounts, rooms and media are verified and reused.

Import verifies original messages and checks each exported token against the
destination user and device. Keep the archive and proxy running for existing
logins. Whole-server migration cannot disable these checks.

For one account, use `--from-type tuwunel` with the [single-account flow](#moving-a-single-account).

### Replacing Synapse on the same server name

This restores sessions, devices and encryption on the same server name.
[Take the source offline for migration](#taking-the-source-offline-for-migration)
and back up its database and media before exporting. Export reads APIs and
database tables separately, so changes during export can make the archive
inconsistent. Reopen access on the destination after import completes without
failures.

```sh
exowodus export --from "$SOURCE_URL" --from-admin-token "$ADMIN" --all-users \
  --synapse-db postgres://synapse@db/synapse \
  --synapse-signing-key /etc/synapse/example.org.signing.key \
  --from-appservice-registration /etc/synapse/bridges/telegram.yaml

# stop Synapse, start Continuwuity with the same server_name

exowodus import --to http://continuwuity:8008 --registration-token "$REG" \
  --to-admin-token "$CADMIN" --relay-name relay.example.net

exowodus proxy --upstream http://continuwuity:8008
```

Keep each bridge's database, crypto store, configuration and registration.
The homeserver backup does not contain the bridge's private encryption keys or
external message mappings. Do not reset the bridge or let two copies use the
same encryption device.

Bridge imports require [original-event transfer](#relay---relay-name), the original
server name and all pending messages delivered to bridges. If Synapse export
reports undelivered messages, run the bridge until it receives them, then stop
it and take a fresh backup before retrying. Synapse does not retry stranded
messages; the error lists the steps to resend them. Replay is refused because new
event IDs break replies, edits, reactions and threads stored in bridge databases.
An archive already replayed with changed IDs requires a fresh destination for
this workflow. Exowodus checks preserved history before releasing bridge delivery;
it does not rewrite bridge databases.

Pass each source bridge registration with `--from-appservice-registration` during
export. Bot and puppet accounts retain their profiles and account data, including
device-less puppets. Existing devices retain their IDs and public keys.
Bridge accounts use appservice credentials and Synapse database data, including
on MAS deployments. Registrations are archived and restored during import.
Pass `--skip-appservice <id>` to leave a bridge's accounts out of the export.

For an older archive whose report says a bridge recipient or inviter was not
restored, recover the omitted accounts before rerunning import:

```sh
exowodus recover-bridge-accounts --archive ./exowodus-archive \
  --from http://source-synapse:8008 --from-admin-token "$ADMIN" \
  --synapse-db postgres://synapse@db/synapse \
  --registration /path/to/bridge-registration.yaml
```

First let Synapse deliver its pending messages to bridges, then stop the bridges
and take a database backup. Keep Synapse running for Exowodus with public access
closed. A MAS database alone does not contain bridge accounts.

The command adds missing accounts and keeps existing users and room history.
Rerun `import` with the same archive to restore the bot devices and retry pending
device messages and invites. Keep the bridge stopped until the filtering step
below is active.

Bridge delivery is held during import so imported history and old commands
cannot be sent to Discord or other bridged services. After importing, keep the
bridge stopped and drain its delivery queue through a temporary filter:

```sh
exowodus repair-bridge --archive ./exowodus-archive \
  --to http://localhost:8008 --to-admin-token "$CADMIN" \
  --registration /path/to/bridge-registration.yaml \
  --public-url http://host.docker.internal:8011
```

This example runs Exowodus on a Docker Desktop host. `--public-url` must reach
Exowodus from Continuwuity. If the registration's bridge URL only resolves inside
Docker, add `--upstream http://localhost:<published-bridge-port>`. Keep the
registration file's original bridge URL; the command changes only the server's
copy. Older archives must pass the same source queue and original-event checks.

Start the bridge when the command prints **bridge filtering active**. The filter
removes exact imported event IDs and forwards new messages, device messages and
other transaction data. It leaves Matrix history intact. Continuwuity retries
failed deliveries when new bridge-room traffic arrives after its backoff;
if the command waits without receiving transactions, send a new message in a
bridge room. Leave the filter running until it reports **direct delivery
restored** and exits. If interrupted, rerun the same command; delivery remains
routed through the filter address. Repeat for each bridge.

The import report's `complete` field covers the data import. Its
`bridge_deliveries_held` list names services still waiting for this step;
`repair-bridge` removes each entry after restoring direct delivery.

For encrypted mautrix bridges on Continuwuity, use `/sync` for encryption data
(`bridge.encryption.appservice: false` in mautrix-discord) and route the bridge's
homeserver URL through `exowodus proxy`. Continuwuity's appservice sender does
not currently push to-device events. Device masquerading alone does not provide
that delivery path. Keep the bridge database and device ID when changing this
setting.

To leave an unavailable room in the archive, add `--skip-room '!room:server'`
to the import command. The exclusion also applies to later imports.

Then route all client and federation traffic through `exowodus proxy`, for
example by pointing your reverse proxy at it instead of Continuwuity. See
[The proxy](#the-proxy).

Rooms shared with other servers are rejoined through them. Continuwuity has a
new signing key, so it needs `trusted_servers` (default `matrix.org`) to fetch
your old key and verify your server's past events.

### Moving to a new server name

With the source server still online:

```sh
exowodus migrate --from https://synapse.example.org --from-admin-token "$ADMIN" --all-users \
  --synapse-db postgres://synapse@db/synapse \
  --to https://continuwuity.example.net --registration-token "$REG" --to-admin-token "$CADMIN"

exowodus proxy --upstream https://continuwuity.example.net   # password migration
exowodus proxy --listen :8080   # behind the old domain's TLS reverse proxy, for old media links
```

Each old account invites its new account into every room with the same power
level, so all rooms, including invite-only and local-only ones, keep working
after the old server shuts down. Invite-only rooms where the old account is not
an admin need Synapse 1.162 or later, or an invite from another member. The new
account sees earlier history when the room's history visibility allows it
(`shared`, the default).

- `--users @a:example.org,@b:example.org` selects a subset of users.
- Accounts without a known password get a random one, written to
  `exowodus-archive/credentials.csv`. The proxy replaces it with the old
  password on first login.

### Moving a single account

No admin access is needed, for example to leave matrix.org. Copy your access
token from Element (Settings → Help & About):

```sh
exowodus migrate --from https://matrix-client.matrix.org --from-token "$TOKEN" \
  --to https://matrix.example.org --registration-token "$REG" --to-password "$NEW_PASSWORD"
```

If the new account already exists and its server uses OAuth, replace
`--registration-token` and `--to-password` with `--to-oauth` and open the logged
URL. A token copied from a client expires after an hour.

### Synapse with MAS

Add `--from-mas-url` and `--from-mas-token`:

- `--from-mas-token` needs the `urn:mas:admin` scope.
- `--from-admin-token` must be a MAS personal token with `urn:synapse:admin:*`.

For automatic token renewal, replace `--from-mas-token` with
`--from-mas-client-id` and `--from-mas-client-secret`. The MAS client must use
`client_secret_basic` and appear in `policy.data.admin_clients`; see the
[MAS admin API setup](https://element-hq.github.io/matrix-authentication-service/topics/admin-api.html#automated-tools).
Use `EXOWODUS_FROM_MAS_CLIENT_ID` and `EXOWODUS_FROM_MAS_CLIENT_SECRET` to keep the
secret out of command arguments.

exowodus impersonates users through MAS personal sessions and reads emails, SSO
links and registration tokens from MAS. Add `--mas-db` to also export
passwords and sessions:

- **Passwords:** pass the MAS configuration to the proxy (`--mas-config`) when
  a password scheme uses a `secret` or Unicode normalization.
- **Legacy sessions:** mapped like Synapse sessions.
- **OAuth 2.0 sessions:** clients refresh their tokens at MAS's token
  endpoint, so route `/oauth2/token` on the MAS domain to the proxy. It answers
  these refreshes with the migrated device's session. It also handles mapped
  OAuth refresh tokens at `/_continuwuity/oauth2/grant/token`, forwarding
  unknown tokens to Continuwuity.

If MAS issued new tokens after export, stop MAS and any running import. Keep
PostgreSQL and Continuwuity running, then reuse the `EXOWODUS_MAS_DB` or
`--mas-db` setting from export:

```sh
exowodus refresh-mas-sessions --archive ./exowodus-archive --to http://localhost:8008
```

Restart the proxy with the same archive. The command checks each destination
session before saving its mapping and reports devices missing from the import.

### SSO users

Enabling OIDC on Continuwuity disables the password logins the import relies
on, but linking identities requires OIDC. So, in order:

1. Run the import.
2. Configure `[global.oauth.oidc]` on Continuwuity.
3. Run `exowodus link-sso --to ... --to-admin-token ...`.

## The proxy

`exowodus proxy` sits in front of Continuwuity and keeps old credentials and
links working:

| What                | How                                                                                                                                                                                                                    |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Sessions            | Old Synapse access and refresh tokens are swapped for sessions on the same devices, so users stay logged in with encryption intact.                                                                                    |
| Passwords           | A user's first password login is checked against the old hash, then the password is set on Continuwuity. Supports Synapse bcrypt, and MAS argon2, PBKDF2 and bcrypt, with or without a secret.                         |
| Media               | Old media IDs are served from the archive, over the client and federation media APIs.                                                                                                                                  |
| Guests              | Synapse guest tokens are macaroons Synapse never stored. Pass `--synapse-macaroon-secret` (Synapse's `macaroon_secret_key`, or `registration_shared_secret` if unset), or `--synapse-signing-key` when neither is set. |
| Registration tokens | Old tokens are swapped for the ones issued on import.                                                                                                                                                                  |
| Shadow bans         | Continuwuity has none, so the proxy answers shadow-banned users' messages, state changes and invites as if they succeeded, without sending them.                                                                       |

`--upstream` must reach Continuwuity directly, for example
`http://continuwuity:8008`. The proxy keeps the original `Host` header, so an
upstream behind the same reverse proxy routes requests back to the proxy.

Archived to-device messages from remote senders are delivered to their original
devices and retained until the client acknowledges receipt.

Proxy request logs include method, host, path, status and duration, with 4xx
responses as warnings and 5xx as errors. `--verbose` also logs request starts.
Verbose OAuth logs also include the public client ID, grant type and whether
the refresh token matched an imported session. Tokens, passwords, headers and
query strings are omitted. `--progress plain` writes plain logs to stderr.

Restart the proxy after importing sessions: it loads the archive at startup.
The `proxy ready` log shows the archive path and imported OAuth refresh count.

The **Before removing the proxy** checklist updates every 30 seconds. Queues
show pending deliveries; password records clear when migrated by the proxy.
Verify manual password resets, active logins and old media links directly with
Continuwuity. Device and media totals stay fixed, and old MAS logins can still
need the proxy on a later refresh.

## Rooms only your server was in

These rooms are recreated under their **original room ID**, so links, key
backups and encrypted messages keep working. There are two modes.

### Replay (default)

Events are replayed one by one, as their original senders and with their
original timestamps:

- Messages, replies, edits, reactions, redactions, membership and state changes
  are all replayed.
- From room version 12 the ID is the hash of the create event, which is
  reproduced with the original creator, content and timestamp.
- Media is re-uploaded and re-pointed.
- Deactivated users are recreated to send their messages, then deactivated
  again.
- Bridge puppets post through their bridge's own token.

### Relay (`--relay-name`)

exowodus hands the rooms over with their **original events**: event IDs,
signatures, senders and timestamps are unchanged. Requires exported original
PDUs, the source signing key and `import --to-admin-token`.

During the import, exowodus runs a temporary federation server under that name
(`--relay-listen`, default `:8448`) that serves the exported events:

1. The relay joins through an authorized invitation, or joins a public room
   directly when its join rules allow it.
2. The relay sends the events it signed to the room's other servers, then a
   migrated member joins through it and Continuwuity backfills the whole
   history from it. Continuwuity does not serve events it received while
   joining, so other servers can only get these from the relay.
3. The relay sends its own signed leave after restoration succeeds.

Use a server name such as `--relay-name relay.example.net`, without `https://`.
The listener uses HTTPS, including behind a reverse proxy. Point the proxy at
`https://<reachable-host>:8448` and configure backend certificate trust. With a
proxy on a Docker bridge network and Exowodus on the host, use the host's LAN
address and `--relay-listen 0.0.0.0:8448`. `127.0.0.1` points inside the container.
For public port 443, use `--relay-name relay.example.net:443` or provide federation
delegation separately. Exowodus does not serve `/.well-known/matrix/server`.
See the [Traefik example](docs/tuwunel.md#relay-behind-traefik).
With nginx on the same host:

```nginx
proxy_pass https://127.0.0.1:8448;
proxy_ssl_verify off;
```

While import is running, test the local listener and public route:

```sh
curl -kfsS https://127.0.0.1:8448/_matrix/key/v2/server
curl -fsS https://relay.example.net/_matrix/key/v2/server
```

`-k` is only for diagnosing the local self-signed listener. Both responses should
identify the configured relay server name.

Exowodus checks that Continuwuity can reach the relay before importing accounts or
rooms. A failed check stops import and appears in `import-report.json`. Room
permissions can still block individual rooms.

Requirements:

- Continuwuity must reach the relay over federation.
- Add the relay to Continuwuity's `trusted_servers`, since it also serves your
  old server's key. With unchanged user IDs, this also permits backfill without
  changing room power levels. Private rooms still need an authorized inviter.
- In federated rooms, other servers must reach the relay at its name with a
  trusted certificate to verify its events. Otherwise they reject later events
  from your server in those rooms.
- Continuwuity must trust the public relay certificate. Use a reverse proxy with
  a trusted certificate, or provide one with `--relay-tls-cert` and
  `--relay-tls-key`. The relay's default certificate is self-signed.

The relay stays in the room until all exported events are backfilled and room
restoration succeeds. Incomplete backfill fails the import; retry with the same
archive and relay configuration. Retries check the relay's membership and rejoin
it if room admission rules allow. Rooms created by earlier attempts are reused.

In federated rooms Continuwuity may ask another server for history first; an
empty answer is retried up to 20 times, or 500 while the relay still has events
to hand over, before backfill fails. Members missing
from the destination's room state are invited by the room's most powerful
migrated member, then joined. History is checked as each migrated member, since
history visibility can hide events from one of them. An archived event that was
redacted later on another server matches its redacted form. An event the source
stored with emptied content matches its original content when that content
reproduces the archived content hash.

Continuwuity only backfills events older than the earliest one it has. If it
continued from another server or the source's history has holes, import offers
it the missing events directly; they then appear out of order in the room's
timeline.

Rooms with a version before 3, or whose event IDs cannot be recomputed from the
exported events, fall back to replay. So do rooms with federation disabled,
which the relay cannot join, unless an appservice account is a member or
`--require-lossless` is set. Replay gives them new room and event IDs.

### Rooms without local members

`--all-users` also exports retained history from rooms that all local users
have left. These rooms are marked `archive_only` in `rooms/*/room.json` and
stay in the archive. Import does not rejoin them or publish their aliases.
Subset and single-account exports omit this inventory.

### Retrying an incomplete migration

Fix the reported cause and rerun with the same archive. Failed event sends,
device-key uploads, pushers and room restoration are not marked complete.
Power transfers that need the old account require rerunning `migrate` while the
source is still online. Account locks, suspensions and deactivations are deferred
until the preceding migration steps succeed.

Reruns keep profiles and settings changed since the last import, and devices
that were logged out. Events signed with keys that are no longer available are
reported as warnings; lossless archives still fail on them.

Older archives may have marked failed steps complete. Upgrading does not repair
those flags or recover skipped data. Compare against the source backup.

## What is migrated

| Area                   | Details                                                                                                                                                                                                                                                                                                                       |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Accounts               | Account (including guests) and admin rights; lock, suspension, deactivation (user IDs stay reserved) and shadow bans (enforced by the proxy); email; SSO identities; display name, avatar, other profile fields and status message                                                                                            |
| Passwords and sessions | Passwords, set by the proxy on first login; existing client sessions, including guest and MAS legacy and OAuth 2.0 sessions (same server name)                                                                                                                                                                                |
| Encryption             | Key backup and secret storage (the recovery key keeps working); cross-signing keys, verifications, devices and their keys, unclaimed one-time and fallback keys, dehydrated devices (same server name); undelivered to-device messages from local users, such as room keys in flight (same server name, needs `--synapse-db`) |
| Data                   | Account data (DM lists, ignore lists, tags, room settings), push rules, pushers, read markers and receipts (private stay private), pending invites and knocks; media, re-uploaded, with old links served by the proxy                                                                                                         |
| Rooms                  | Memberships, power levels, per-room nicknames and avatars, local aliases, room directory listings; [rooms only your server was in](#rooms-only-your-server-was-in), with full history including encrypted messages; bridges (appservices) with their portal rooms and puppets                                                 |
| Server                 | Registration tokens (old strings work through the proxy); blocked rooms; reports of events, rooms and users, refiled by their reporters with their original date so they reach the Continuwuity admin room (needs `--synapse-db`)                                                                                             |

## What cannot be migrated

- **Messages from other servers' users in replayed rooms.** Events are signed
  by their origin server, and exowodus cannot sign as another server. `@exodus`
  posts them as notices naming the sender. Relayed rooms keep them.
- **Some timestamps in replayed rooms** (relayed rooms keep them all). These
  carry the import time:
  - events generated by room creation: the creator's join, power levels, join
    rules, history visibility and guest access
  - redactions in rooms before version 11, since only Continuwuity's `/redact`
    route, which takes no timestamp, sets their target
- **Identities, on a new server name.** Devices, cross-signing and
  verifications embed the old user ID, so users sign in again and set up a new
  identity. The recovery key still restores the key backup. Old messages stay
  in the shared rooms and are visible when history visibility allows.
- **Per-thread read receipts.** Continuwuity keeps one receipt per room, so
  only the main one is restored.
- **Private read receipts on backfilled events**, i.e. history fetched from
  other servers or from the relay.
- **To-device messages from other servers.** Only their server can send them.
  Clients request missing room keys again.
- **Features Continuwuity lacks:** phone numbers, multiple email addresses,
  media quarantine (quarantined media is not exported), per-user rate limits,
  server notices, consent tracking and retention policies.
- **Synapse's configuration.** Configure Continuwuity yourself.

If a recreated room once had users from other servers, it keeps its ID and the
report warns about it: if one of those servers rejoins, it may reject the
recreated room.

For test commands and compatibility workarounds, see the [development notes](docs/development.md).

## License

[Apache-2.0](LICENSE)
