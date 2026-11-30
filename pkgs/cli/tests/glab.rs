#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::{
    fs,
    process::{Command, Stdio},
};

#[test]
fn glab_sync_preflights_the_entire_list_confirms_and_reports_errors_verbatim() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("fake glab.sh");
    let mutations = dir.path().join("mutations");
    fs::write(&script, r#"
test "$1" = wrapper || exit 91
shift
case "$*" in
  'api user/keys --paginate --output ndjson --hostname git.example')
    echo "{\"id\":1,\"title\":\"$(whoami)@$(hostname)/seccy/stale\",\"key\":\"ssh-type AAA\",\"usage_type\":\"auth\"}"
    case "$MODE" in
      malformed) echo '{"unexpected":"second row"}' ;;
      failed) printf 'original error' >&2; exit 42 ;;
    esac ;;
  'api user/keys/1 --method DELETE --hostname git.example')
    echo 1 >> "$MUTATIONS" ;;
  *) exit 92 ;;
esac
"#).unwrap();
    let run = |mode: &str, flags: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_seccy"))
            .args(["glab", "sync", "--hostname", "git.example", "--cmd"])
            .arg(format!("/bin/sh '{}' wrapper", script.display()))
            .args(flags)
            .current_dir(dir.path())
            .env("XDG_CONFIG_HOME", dir.path().join("config"))
            .env("XDG_STATE_HOME", dir.path().join("state"))
            .env("MODE", mode)
            .env("MUTATIONS", &mutations)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let refused = run("", &[]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("confirmation requires a terminal"));
    let malformed = run("malformed", &["--yes"]);
    assert!(!malformed.status.success());
    assert!(String::from_utf8_lossy(&malformed.stderr).contains("invalid glab key list"));
    let failed = run("failed", &["--json", "--yes"]);
    assert!(!failed.status.success());
    assert!(failed.stdout.starts_with(b"{\"id\":1,"));
    assert_eq!(failed.stderr, b"original error");
    assert!(!mutations.exists());
    let applied = run("", &["-y", "--jq", ".plan.remove[0].id"]);
    assert!(applied.status.success(), "{applied:?}");
    assert_eq!(applied.stdout, b"1\n");
    assert_eq!(fs::read_to_string(mutations).unwrap(), "1\n");
}
