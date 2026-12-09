# Self-hosted result linking

Send saved findings from several machines to a hub you run yourself, with no accounts, billing or remote command execution. Linking is opt-in and experimental. Local scans, the mailbox, the dashboard and MCP never need it.

`vorda link --help` lists the actions, and `vorda link ACTION --help` shows the options one action takes. Every action's options are in [cli.md](cli.md#vorda-link). The hub and each endpoint keep their own database file (`--db`). Both hold private inventory, so keep them on a local filesystem with restricted access.

## What leaves the machine

Linking sends two kinds of payload, and they carry different data.

- **A scan result** (`export` and `queue`) holds package ecosystem, name and version, advisory IDs, advisory source host names, hashed locations and finding keys, and scan metadata. Absolute paths, titles, environment and file contents stay local. Hashes are not encryption: a guessable path can still be recognised, and package names can reveal what you build.
- **A native assessment** (`queue-native`, see [below](#native-assessments)) carries much more: the full text of every lockfile you selected, its path relative to the captured root, every package record, the binding (organization, site, device, scope and source names) and the capture times. The hub needs the lockfile text to re-read it. Select only lockfiles you are willing to send in full.

Each scan saves its result as `last-scan.json` in the state folder. The examples below scan with `vorda --state ./state scan PATH`, so the result is `./state/last-scan.json`; without `--state`, use the `last-scan.json` in your default state folder. Preview a scan result before you turn on delivery:

```sh
vorda --state ./state scan .
vorda link --db ./outbox.db export --result ./state/last-scan.json --consent > result.json
```

`export` prints the batch that `queue` builds from the same arguments. `--deny-package NAME` leaves a package out, and applies only to the command it is given to, so pass the same `--deny-package` options to `queue` that you previewed with `export`. Any deny list marks the whole scope partial, so leaving a package out can never make its findings look resolved. `export` cannot preview a native assessment; the saved view that `capture-export` writes is what `queue-native` sends.

## Credentials

Generate every invite, device and reader credential as its own high-entropy value (32 to 256 characters) in your secret manager, and never use one value for two roles. Pass them as environment variables; every command takes the variable's name (`--invite-env`, `--credential-env`, `--reader-env`), never the value. Vorda never generates, stores or prints credentials. Keep them out of shell arguments, URLs and config files.

Local commands refuse a reader value as an invite or device credential, and the reverse. Two paths do not check, so keeping the values distinct is up to you: network enrollment (`enroll`) does not check, so that an invite holder cannot test guesses against reader credentials, and a hub database or readers file restored from a backup may already share a value. Restore only backups made with distinct values.

## Set up a hub and enroll a device

On the hub, create a single-use invite for one organization and site, then start the listener (loopback by default):

```sh
vorda link --db ./hub.db invite --org example --site lab --invite-env LINK_INVITE
vorda link --db ./hub.db serve
```

For remote devices, either put the listener behind your own HTTPS reverse proxy that keeps the `Authorization` header and limits connections, or let it serve TLS itself with `serve --bind ADDRESS --cert FILE --key FILE` (the systemd unit in [packaging/linking/vorda-hub.service](../packaging/linking/vorda-hub.service) does this). Clients accept plain HTTP only on loopback, verify certificates and refuse redirects. The listener is a small serial service, not a public edge server or dashboard.

On each device, with both credentials set:

```sh
vorda link --db ./outbox.db enroll --hub https://hub.example.test --invite-env LINK_INVITE --credential-env LINK_DEVICE
vorda --state ./state scan .
vorda link --db ./outbox.db queue --result ./state/last-scan.json --consent
vorda link --db ./outbox.db send --hub https://hub.example.test --credential-env LINK_DEVICE
vorda link --db ./outbox.db health
```

Run `queue` after each scan and `send` on a schedule. `send` delivers the oldest due entry, retries with backoff, and never drops a queued result. `health` reports entries that need you (`needs_attention`), for example after a refused credential.

`enroll` prints the device's `device` ID and enrollment `generation`; keep them for native assessments below.

Manage devices on the hub machine. Show a device's enrollment, findings and coverage:

```sh
vorda link --db ./hub.db snapshot --device ID
```

Rotate a device's credential. `rotate` sets the new credential and keeps the old one working for `--overlap` seconds (default 300, at most one hour) so the device can switch over. Only an enrolled device that has not been revoked can rotate:

```sh
vorda link --db ./hub.db rotate --device ID --credential-env LINK_DEVICE_NEW --overlap 300
```

Decommission a device. Revoking takes effect immediately and cannot be undone: the device can no longer send, rotate or come back, and reinstalling it means a new outbox and a new enrollment:

```sh
vorda link --db ./hub.db revoke --device ID
```

## Native assessments

`vorda capture` records every package in the lockfiles you select, as a trusted local request. A minimal `request.json`, with `device` and `generation` from `enroll` and the organization and site of its invite:

```json
{
  "token": "web-2026-12-06-1",
  "binding": {"tenant": "example", "site": "lab", "device": "DEVICE", "generation": "GENERATION", "scope": "web", "source": "ci"},
  "root": "/srv/app",
  "inputs": ["package-lock.json"],
  "observed_at": "1796544000",
  "completed_at": "1796544060"
}
```

`root` is an absolute path with no symbolic links, `inputs` are lockfile paths relative to it, and the times are decimal Unix timestamps written as strings (a JSON number anywhere in the request is refused). Use a new `token` for each capture. The hub must allow the source first (`capture-allow`, [below](#who-may-send-and-who-may-read)). Every field and limit is defined in [rust/src/store/capture.rs](../rust/src/store/capture.rs).

`capture` prints a `snapshot_id`. Export that snapshot and send it through the same outbox, using the same `--state` for every capture command:

```sh
vorda --state ./state capture request.json
vorda --state ./state capture-export SNAPSHOT_ID ./view.json
vorda link --db ./outbox.db queue-native --capture ./view.json --consent
vorda link --db ./outbox.db send --hub https://hub.example.test --credential-env LINK_DEVICE
```

The hub re-reads every lockfile in the view and accepts it only when the records match exactly.

When a source is gone, retire it the same way. `capture-retire` only saves a retirement locally and prints its `snapshot_id`; the hub shows the source's packages as retired, rather than resolved, once that snapshot is exported, queued and sent:

```sh
vorda --state ./state capture-retire --scope web --source ci
vorda --state ./state capture-export SNAPSHOT_ID ./retired.json
vorda link --db ./outbox.db queue-native --capture ./retired.json --consent
vorda link --db ./outbox.db send --hub https://hub.example.test --credential-env LINK_DEVICE
```

Native assessments need hub schema 2. Hubs never upgrade on their own: stop `serve`, run `vorda link --db ./hub.db migrate`, and start `serve` again. `migrate` keeps a backup, and `restore` goes back to it while nothing would be lost. `migrate --change-log` moves to schema 3, which answers `changes` faster with the same results. Back up the hub before either.

## Who may send and who may read

- **Senders.** On schema 2 or later, a device may post native assessments only for sources you allow: `capture-allow --device ID --source NAME`, and `capture-deny` to take it back. Both work while `serve` runs.
- **Readers.** `reader-grant --reader-env NAME --label LABEL --org ORG --site SITE --ttl SECONDS` creates a read-only credential for those sites. Add `--device` or `--source` to narrow it. `--site`, `--device` and `--source` can each be given more than once. Grants expire (at most 90 days), and `reader-revoke --reader ID` ends one early. A reader credential cannot send, and a device credential cannot read, as long as no value serves both roles (see [Credentials](#credentials)).

Grants are stored next to the hub database (`hub.db.capture-grants`, `hub.db.readers`). Back them up with it. Restoring an older readers file brings back readers you revoked since, so revoke them again.

## Reading results

Readers query the hub with `POST /v2/read/<route>` and `Authorization: Bearer <reader credential>`. The routes are `devices`, `device`, `findings`, `finding`, `status`, `sources`, `inventory`, `changes` and `evidence`; their request fields are defined in [rust/src/fleet/http.rs](../rust/src/fleet/http.rs). Answers only cover what the grant allows, page with a cursor, and quote any text a device wrote so a client can treat it as data.

Read every answer with its coverage and age. A device that stopped reporting keeps its last results, and an empty list never means clean.

### From an agent: `hub-mcp`

`vorda hub-mcp --hub URL --reader-env NAME [--ca-file PATH]` is a local MCP server with one read-only tool per route. Add it to Claude Code or Codex with [fleet-clients.md](fleet-clients.md).

## Not included

Collectors, accounts or single sign-on, automatic scheduling or enrollment recovery, general backup tooling, managed hosting and measured fleet capacity. The hub database defaults to a 1 GiB ceiling. A fleet sending full native assessments needs a larger `--max-db-mib MIB`; pass the same value to every hub action that accepts it (`serve`, `migrate`, `invite`, `revoke`, `rotate`, `snapshot`, `enroll-local`, `import`, `reader-grant` and `reader-revoke`, as each action's `--help` shows).
