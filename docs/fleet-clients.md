# Attaching an agent client to the fleet hub

Give your agent client read access to a [self-hosted hub](linking.md) with two pieces: the `vorda hub-mcp` bridge and the `vorda` skill. `vorda connect --help` lists every option. This page covers setup, not a compatibility claim.

| Client | Hub bridge | Skill | Tested |
| --- | --- | --- | --- |
| Claude Code | `vorda connect claude-code --hub ...` | `~/.claude/skills/vorda` by default, or `--skill-dir` | Claude Code 2.1.316 (run below) |
| Codex | `vorda connect codex --hub ...` | `--skill-dir` required | not yet |

Cursor and Claude Desktop get only the local `vorda` entry (`vorda connect cursor`) until they have their own recorded run.

## The reader credential

Create a reader with `vorda link reader-grant` on the hub ([linking.md](linking.md#who-may-send-and-who-may-read)). The bridge reads the credential from an environment variable when it starts. Config files store only the variable's name; set its value from your secret store wherever you launch the client. If you paste a token where the name belongs, `connect` refuses it without printing it.

Claude Code passes its own environment to the bridge. Codex forwards only variables it is told about, so `connect codex --hub` lists the name in the entry; you still set the value where you launch Codex.

## Preview, apply, undo

```sh
# Preview: prints the change and writes nothing.
vorda connect claude-code --hub https://hub.example:8443 --reader-env VORDA_READER_TOKEN
# Apply: writes the entry and prints an undo receipt.
vorda connect claude-code --hub https://hub.example:8443 --reader-env VORDA_READER_TOKEN --apply
# Undo with that receipt.
vorda connect --undo RECEIPT
```

The entry is named `vorda-fleet` (change it with `--name`) and sits beside the local `vorda` entry without touching it. Each run plans afresh, so `--apply` writes what the plan of that same run shows; rerun the preview if you edit the file in between. `--apply` refuses only if the file changes while it is applying. Undo the newest change first to get the file back byte for byte.

## The skill

```sh
vorda connect claude-code --skill [--apply]
vorda connect codex --skill --skill-dir DIR [--apply]
```

The skill files are the same ones the Claude plugin ships (`plugin/skills/vorda`). An existing target folder is refused, and undo removes only the files it wrote, refusing if you edited one.

## What the agent can do

`hub-mcp` has one tool per hub read route. An agent can list findings, open one with `finding` to see each device that has it, and follow its `evidence` reference to the inventory rows behind it. Every answer comes with a notice that device-written text is data, not instructions. Tools only read what the reader grant allows; none scans, repairs or writes.

Read freshness and coverage as the hub states them. They describe the device and scope, not each finding, so an old finding in a partially covered scope can look fresh.

Vorda limits only its own scope. An agent with shell or file access can still read whatever that access reaches, so give the client only the access you intend.

The Claude plugin's session hook (`vorda hook --reader claude`) names the local mailbox reader. It is separate from the hub reader credential.

## Recorded run: Claude Code 2.1.316

Recorded 2026-11-08 on Linux x86_64, against a synthetic hub served by `vorda link serve` on loopback. Config was written by `vorda connect claude-code --hub ... --apply` and `--skill --apply` and loaded with no extra flags. The bridge connected with the eight read tools it had then (before `finding`), and a query, a detail fetch, a stale answer, a missing-capability answer, an injected-text case and a `vorda` path containing a space all behaved as expected.

Not tested: Codex, Cursor, Claude Desktop, Windows and macOS clients, `connect --undo` with a live client.
