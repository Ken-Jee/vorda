# Saved inventory reader

`vorda snapshot-read SNAPSHOT.json GRANT.json QUERY.json AS_OF` answers one query against a saved inventory snapshot and prints one JSON response. `vorda snapshot-read --help` prints the usage.

It is a local, offline reader for snapshots you already trust:

- **Inputs are trusted.** The snapshot, the grant and the `AS_OF` time (a decimal Unix timestamp such as `1793898330`) are taken as given. There is no authentication; the grant only narrows what the answer shows.
- **It touches nothing else.** No file search, scan, network request or state, even with `--state DIR`.
- **It never claims clean.** Missing coverage is reported as unknown, and it never says a fix is verified.

## Exit codes

- `0`: the answer is on stdout.
- `2`: no answer. Stdout holds `{ "error": TAG, "data": null }`, and the tag never echoes paths or contents. Three tags mean an input failed: `integrity_failure` (the snapshot), `invalid_grant` and `invalid_query`. Two are normal outcomes for valid input: `scope_widening_refused` (the query asks for more than the grant allows) and `not_found_or_not_authorized` (the record does not exist or the grant does not cover it).
- `64`: wrong number of arguments. Stdout is empty and stderr holds the usage error.

## Comparing two snapshots

Run the command once per snapshot with its own grant, then compare the answers by component ID. The reader does not diff snapshots, and a package missing from a later snapshot is not proof it was fixed.

## Where the rules live

The input formats, limits and grant rules are defined by the code in [rust/src/snapshot.rs](../rust/src/snapshot.rs) and pinned by the acceptance cases in [rust/tests/fixtures/snapshot-reader.json](../rust/tests/fixtures/snapshot-reader.json). This reader is not a production service or a fleet acceptance result.
