# CLI output gallery

Each `.snap` file preserves the CLI's text and ANSI styling. `cat` it in a
terminal to see the original colors, bold headers, and dimmed values. Picker
snapshots contain one visible frame without cursor movement or screen clearing.
`./run.sh` shows escape bytes as `\x1b` in diffs so style-only changes are
visible. A command that prints nothing has a zero-byte snapshot.

```sh
cd pkgs/cli/test/system/snapshots
cat providers-algorithms-compact.snap
cat secrets-enroll-selected.snap
cat keys-remove-cancelled.snap

./run.sh                          # run the fixture CLI and diff against saved output
./run.sh providers-algorithms     # check one group
./run.sh --inspect secrets-set-filtered  # run one live scenario
./run.sh --list                   # list scenario names
./run.sh --inspect                # run each command at your current terminal width
./run.sh --inspect --step         # press any key between commands; Ctrl-C exits
./run.sh -u keys-list             # regenerate just these snapshots
```

Inspect builds the fixture CLI once and measures the terminal width before each
scenario. Checking and updating use the widths in `cases.py` for repeatable diffs.
These modes use macOS, Cargo, and Python 3
(standard library). The gallery covers the canonical commands, including the
Linux `init` output using fixture device data. Shortcuts share the same handlers
and snapshots: e.g. `list` → `keys-list`, `keys algorithms` →
`providers-algorithms`, and `x` → `secrets-exec`.

**Adding a state:** add an invocation to `cases.py` and run `./run.sh -u <name>`.
Pick a fixture state, width, and optional input. For an interactive picker,
specify the visible marker to wait for, the keys to send, and the frame to keep.
Use `status=1` for a deliberate command error so a broken setup isn't mistaken
for new expected output. These are visual examples, not assertions about side
effects or cryptographic correctness.

`driver.rs` builds as a separate Cargo example with the real CLI handlers.
`platform.rs` supplies deterministic hardware responses, and `stubs/` supplies
the service and forge commands. Each scenario gets a fresh home and config;
agent scenarios use a private socket and the same fixture binary. Sample
secrets and ciphertext are test data. No hardware, credentials, installed
service, or network access is needed to run the scenarios.

Snapshots use a fixed-size terminal rather than piping stdout (which would
select TSV). Prompts and diagnostics written to the terminal are included.
The runner replaces the changing temporary path with `/private/tmp/seccydemo`;
it preserves the command's final newline, or lack of one. Build and runner
diagnostics go to stderr.
