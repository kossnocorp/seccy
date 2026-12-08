#![cfg(target_os = "macos")]
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use seccy_core::{Identity, Mode, envelope};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    process::{Command, Output, Stdio},
};

fn identity() -> Identity {
    let hex = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
    let point = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>();
    Identity::new("test-key", Mode::Prompt, &point).unwrap()
}
fn cmd(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_seccy"));
    c.current_dir(dir)
        .env_remove("SECCY_IDENTITY")
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("XDG_RUNTIME_DIR", dir.join("run"))
        .env("LOG_LEVEL", "trace")
        .stdin(Stdio::null());
    c
}
fn ok(output: Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn key_specifier_conflicts_are_rejected_before_registration() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("custom.toml");
    for (flags, error) in [
        (vec!["--kind", "secure-enclave", "--piv"], "--piv conflicts"),
        (
            vec!["--kind", "piv", "--use", "ssh-sign"],
            "direct PIV supports only",
        ),
        (
            vec!["--piv", "--use", "secrets", "--use", "ssh-auth"],
            "direct PIV supports only",
        ),
        (
            vec![
                "--kind",
                "secure-enclave",
                "--mode",
                "notify",
                "--verify",
                "user-presence",
            ],
            "notify mode does not accept verify",
        ),
    ] {
        let out = cmd(dir.path())
            .args(["keys", "add", "candidate", "--json", "-c"])
            .arg(&config)
            .args(flags)
            .output()
            .unwrap();
        assert!(!out.status.success());
        let response: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(
            response["error"].as_str().unwrap().contains(error),
            "{response}"
        );
        assert!(!config.exists());
    }
}
fn initialize(dir: &Path) -> String {
    let public = envelope::from_identity(&identity()).unwrap();
    ok(cmd(dir)
        .args(["s", "recipients", "add", "mac", &public, "--json"])
        .output()
        .unwrap());
    public
}

#[test]
fn providers_report_binding_status_without_a_card_or_enrollment() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let path = dir.join("providers.toml");
    let binding = envelope::from_identity(&identity())
        .unwrap()
        .replace("seccy-se1:", envelope::PIV_RECIPIENT);
    fs::write(&path,format!("[keys.auth]\nkind='secure-enclave'\n[keys.signing]\nkind='secure-enclave'\n[keys.yubikey1]\nkind='piv'\nuse='secrets'\n[ keys.ready ]\nkind='piv'\nuse='secrets'\nbind='{binding}'\n")).unwrap();
    let args = ["-c", "providers.toml", "--json"];
    let listed = ok(cmd(dir)
        .args(["providers", "list"])
        .args(args)
        .output()
        .unwrap());
    let entries = listed["providers"].as_array().unwrap();
    if let Some(row) = entries.iter().find(|p| p["name"] == "touchid") {
        assert_eq!(row["status"], "available");
    }
    assert!(
        entries
            .iter()
            .all(|p| matches!(p["name"].as_str(), Some("touchid" | "yubikey1" | "ready")))
    );
    assert!(
        entries
            .iter()
            .any(|p| p["name"] == "yubikey1" && p["status"] == "not_provisioned")
    );
    assert!(
        entries
            .iter()
            .any(|p| p["name"] == "ready" && p["status"] == "provisioned")
    );
    let out = cmd(dir)
        .args(["s", "enroll", "yubikey1"])
        .args(args)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("seccy providers provision yubikey1"));
    let result = ok(cmd(dir)
        .args(["providers", "provision", "ready"])
        .args(args)
        .output()
        .unwrap());
    assert_eq!(result["providers"][0]["status"], "provisioned");
    assert!(!dir.join("seccy.toml").exists());
}

#[test]
fn enrollment_does_not_treat_a_public_recipient_as_a_configured_key() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let binding = envelope::from_identity(&identity())
        .unwrap()
        .replace("seccy-se1:", envelope::PIV_RECIPIENT);
    ok(cmd(dir)
        .args(["s", "recipients", "add", "unconfigured", &binding, "--json"])
        .output()
        .unwrap());
    let file = dir.join("seccy.toml");
    let before = fs::read(&file).unwrap();
    fs::write(
        dir.join("prefs.toml"),
        "identity=['touchid','unconfigured']",
    )
    .unwrap();
    for selector in [
        vec!["unconfigured"],
        vec!["-i", "unconfigured"],
        vec!["-c", "prefs.toml"],
    ] {
        let out = cmd(dir)
            .args(["s", "enroll", "--json"])
            .args(selector)
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stdout)
                .contains("unconfigured enrollment identity unconfigured")
        );
        assert_eq!(fs::read(&file).unwrap(), before);
    }
}

#[test]
fn mixed_piv_file_encrypts_offline_and_rejects_an_unaddressed_bootstrap_identity() {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let mac = initialize(dir);
    let binding = |n| {
        format!(
            "{}{}",
            envelope::PIV_RECIPIENT,
            B64.encode(
                p256::SecretKey::from_slice(&[n; 32])
                    .unwrap()
                    .public_key()
                    .to_encoded_point(false)
            )
        )
    };
    let piv = binding(2);
    ok(cmd(dir)
        .args(["s", "recipients", "add", "portable", &piv, "--json"])
        .output()
        .unwrap());
    set(dir, "TOKEN", b"mixed recipients");
    let doc: toml::Value =
        toml::from_str(&fs::read_to_string(dir.join("seccy.toml")).unwrap()).unwrap();
    let ciphertext = doc["secrets"]["TOKEN"]["value"].as_str().unwrap();
    assert!(ciphertext.starts_with("seccy:secrets:v2:"));
    let env = envelope::Envelope::parse(ciphertext, "TOKEN").unwrap();
    env.matches(&[mac.clone(), piv.clone()]).unwrap();
    assert!(
        env.matches(&[mac, piv.replace(envelope::PIV_RECIPIENT, "seccy-se1:")])
            .is_err()
    );
    fs::write(
        dir.join("bootstrap.toml"),
        format!(
            "[keys.recovery]\nkind='piv'\nuse='secrets'\nbind='{}'\n",
            binding(3)
        ),
    )
    .unwrap();
    let out = cmd(dir)
        .env("SECCY_IDENTITY", "recovery")
        .args([
            "s",
            "get",
            "TOKEN",
            "-c",
            "bootstrap.toml",
            "-i",
            "wrong",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let error: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        error["error"].as_str().unwrap().contains("not a recipient"),
        "{error}"
    );
    assert!(!dir.join("state/seccy/state.toml").exists());
}
fn set(dir: &Path, name: &str, bytes: &[u8]) {
    let mut c = cmd(dir)
        .args(["s", "set", name, "--from-stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(bytes).unwrap();
    ok(c.wait_with_output().unwrap());
}

#[test]
fn shell_wrappers_pin_the_source_and_keep_overrides_in_the_shell() {
    use sha2::{Digest, Sha256};
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    // Same-name wrapping: "demo" must reach this executable exactly once.
    let bin = home.join("bin");
    fs::create_dir(&bin).unwrap();
    let target = bin.join("demo");
    fs::write(&target, "#!/bin/sh\nexec /bin/sh \"$@\"\n").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
    let public = initialize(home);
    set(home, "PERSONAL", b"personal");
    set(home, "WORK", b"work");
    let root = home.join("seccy.toml");
    let doc: toml::Value = toml::from_str(&fs::read_to_string(&root).unwrap()).unwrap();
    let personal = doc["secrets"]["PERSONAL"]["value"].as_str().unwrap();
    let work = doc["secrets"]["WORK"]["value"].as_str().unwrap();
    let spec = |source: &str, secret: &str| {
        format!(
            r#"[recipients]
mac = "{public}"
[profiles.shared.secrets.{source}]
value = "{secret}"
[profiles.shared.bundles.selected]
secrets = ["{source}:TOKEN"]
[wrappers.demo]
args = ["-c", 'printf "%s|%s\n" "$TOKEN" "$1"', "demo"]
bundles = "selected"
profile = "shared"
"#
        )
    };
    let global = home.join("config/seccy/secrets.toml");
    fs::create_dir_all(global.parent().unwrap()).unwrap();
    fs::write(global, spec("PERSONAL", personal)).unwrap();
    fs::remove_file(root).unwrap();
    let project = home.join("project");
    fs::create_dir(&project).unwrap();
    fs::write(project.join("seccy.local.toml"), spec("WORK", work)).unwrap();
    for shell in ["bash", "zsh", "fish"] {
        if Command::new(shell).arg("--version").output().is_err() {
            continue;
        }
        let init = if shell == "fish" {
            "seccy activate fish | source"
        } else if shell == "bash" {
            r#"eval "$(seccy activate bash)""#
        } else {
            r#"eval "$(seccy activate zsh)""#
        };
        let prompt = match shell {
            "bash" => "_seccy_prompt",
            "zsh" => r#"for hook in "${precmd_functions[@]}"; do "$hook"; done"#,
            "fish" => "emit fish_prompt",
            _ => unreachable!(),
        };
        let script = format!(
            r#"{init}
/usr/bin/env demo "a b"
cd project && demo --help
seccy w activate demo:pinned
cd ..
pinned "a b"
seccy w deactivate demo
cd project
command seccy w active
seccy w active
seccy w reset
demo '$(literal)'
printf '[wrappers.extra]\nsecrets=["WORK"]\n' > seccy.toml
{prompt}
/bin/sh -c 'case "$(command -v extra)" in "$XDG_STATE_HOME"/seccy/wrappers/*/extra/extra) echo discovered;; esac'
printf '[wrappers.renamed]\nsecrets=["WORK"]\n' > seccy.toml
{prompt}
/bin/sh -c '! command -v extra && command -v renamed >/dev/null && echo renamed'
/bin/rm seccy.toml
{prompt}
/bin/sh -c '! command -v renamed && echo removed'
"#
        );
        let out = Command::new(shell)
            .arg(match shell {
                "bash" => "--norc",
                "zsh" => "-f",
                "fish" => "--no-config",
                _ => unreachable!(),
            })
            .args(["-c", &script])
            .current_dir(home)
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_STATE_HOME", home.join("state"))
            .env_remove("SECCY_IDENTITY")
            .env(
                "PATH",
                format!(
                    "{}:{}:{}",
                    bin.display(),
                    Path::new(env!("CARGO_BIN_EXE_seccy"))
                        .parent()
                        .unwrap()
                        .display(),
                    std::env::var("PATH").unwrap()
                ),
            )
            .env("PERSONAL", "personal")
            .env("WORK", "work")
            .env(
                "__SECCY_PERSONAL__",
                format!("sha256:{:x}", Sha256::digest(personal.as_bytes())),
            )
            .env(
                "__SECCY_WORK__",
                format!("sha256:{:x}", Sha256::digest(work.as_bytes())),
            )
            .output()
            .unwrap();
        assert!(out.status.success(), "{shell}: {out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "personal|a b\nwork|--help\nwork|a b\ndemo\npinned\nwork|$(literal)\ndiscovered\nrenamed\nremoved\n",
            "{shell}: {out:?}"
        );
    }
}

#[test]
fn manual_wrappers_add_and_run_in_the_exact_declaring_file() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fs::write(
        dir.join("seccy.toml"),
        "[profiles.work.bundles.deploy]\nsecrets=['PARENT_ONLY']\n",
    )
    .unwrap();
    let file = dir.join("seccy.local.toml");
    fs::write(&file, "# retain this comment\n[profiles.work]\n").unwrap();
    let args = [
        "wrappers",
        "add",
        "deploy-cli",
        "--cmd",
        "true",
        "--arg=--flags",
        "--profile",
        "work",
        "--secrets",
        "A:B",
        "--secrets",
        "C",
        "--bundles",
        "deploy",
        "--no-auto",
        "--json",
    ];
    ok(cmd(dir).args(args).output().unwrap());
    let saved = fs::read_to_string(&file).unwrap();
    assert!(saved.starts_with("# retain this comment"));
    let doc: toml::Value = toml::from_str(&saved).unwrap();
    assert_eq!(
        doc["wrappers"]["deploy-cli"]["secrets"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(!cmd(dir).args(args).output().unwrap().status.success());
    assert_eq!(fs::read_to_string(&file).unwrap(), saved);
    let list = ok(cmd(dir).args(["w", "list", "--json"]).output().unwrap());
    assert_eq!(list["wrappers"][0]["status"], "manual-only");
    let pin = cmd(dir)
        .args(["w", "activate", "deploy-cli:go"])
        .output()
        .unwrap();
    assert!(pin.status.success(), "{pin:?}");
    let state = std::str::from_utf8(&pin.stdout)
        .unwrap()
        .trim()
        .strip_prefix("_seccy_apply ")
        .unwrap();
    let run = || {
        cmd(dir)
            .args(["w", "run", "go", "--"])
            .env("SECCY_WRAPPER_STATE", state)
            .output()
            .unwrap()
    };
    let missing = run();
    assert!(!missing.status.success());
    let error = String::from_utf8_lossy(&missing.stderr);
    assert!(
        error.contains("unknown bundle deploy") && error.contains("seccy.local.toml"),
        "{error}"
    );
    fs::remove_file(file).unwrap();
    let missing = run();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("missing wrapper source"));
}

/// Interactive: tests a disposable secret and an existing slot only. No token
/// write or provisioning. Real user must enter the PIN and touch twice.
#[test]
#[ignore = "requires an enrolled physical PIV token, macOS GUI and SECCY_PIV_TEST_BIND"]
fn physical_piv_bootstrap_without_agent_or_registry() {
    let binding =
        std::env::var("SECCY_PIV_TEST_BIND").expect("set the expected slot 9d public binding");
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    ok(cmd(dir)
        .args(["s", "recipients", "add", "recovery", &binding, "--json"])
        .output()
        .unwrap());
    fs::write(
        dir.join("bootstrap.toml"),
        format!("identity=['recovery','touchid']\n[keys.recovery]\nkind='piv'\nuse='secrets'\nbind='{binding}'\n"),
    )
    .unwrap();
    let clear = b"bootstrap-test\0\n";
    set(dir, "TOKEN", clear);
    let project = dir.join("seccy.toml");
    let before = fs::read_to_string(&project).unwrap();
    let renamed = before.replacen("recovery =", "project-label =", 1);
    assert_ne!(before, renamed);
    fs::write(project, renamed).unwrap();
    for selector in [vec!["-i", "recovery"], vec![]] {
        let output = cmd(dir)
            .args(["s", "get", "TOKEN", "-c", "bootstrap.toml"])
            .args(selector)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, clear);
    }
    assert!(!dir.join("state/seccy/state.toml").exists());
}
fn mock_agent(
    dir: &Path,
    responses: Vec<Result<Vec<u8>, &'static str>>,
) -> std::thread::JoinHandle<Vec<Value>> {
    mock_agent_mode(dir, responses, Mode::Prompt)
}
fn mock_agent_mode(
    dir: &Path,
    responses: Vec<Result<Vec<u8>, &'static str>>,
    mode: Mode,
) -> std::thread::JoinHandle<Vec<Value>> {
    let paths = seccy_core::storage::Paths::resolve(Some(dir), |name| match name {
        "XDG_CONFIG_HOME" => Some(dir.join("config")),
        "XDG_STATE_HOME" => Some(dir.join("state")),
        "XDG_RUNTIME_DIR" => Some(dir.join("run")),
        _ => None,
    })
    .unwrap();
    fs::create_dir_all(&paths.state).unwrap();
    fs::set_permissions(&paths.state, fs::Permissions::from_mode(0o700)).unwrap();
    let key = identity();
    let state = seccy_core::state::State {
        touchid: None,
        keys: [(
            key.name.clone(),
            seccy_core::state::Record {
                display_name: None,
                policy: None,
                uses: None,
                github_roles: None,
                gitlab_roles: vec![],
                storage_id: None,
                retired: false,
                alias: None,
                secrets: true,
                mode,
                github: None,
                config: paths.config.clone(),
                email: None,
                public_key: Some(key.public_key),
                fingerprint: Some(key.fingerprint),
            },
        )]
        .into(),
    };
    state.save(&paths).unwrap();
    serve_mock_agent(&paths.runtime, key.name, responses)
}

fn serve_mock_agent(
    runtime: &Path,
    expected_key: String,
    responses: Vec<Result<Vec<u8>, &'static str>>,
) -> std::thread::JoinHandle<Vec<Value>> {
    fs::create_dir_all(runtime).unwrap();
    fs::set_permissions(runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = runtime.join("secrets.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    // Nonblocking accept gives a failing CLI test a bounded failure instead of a hang.
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let mut requests = Vec::new();
        let mut responses = responses.into_iter();
        while let Some(response) = responses.next() {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "CLI never connected to agent"
                        );
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(e) => panic!("{e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let request: Value = serde_json::from_slice(
                &seccy_core::agent::read_frame(&mut stream).unwrap().unwrap(),
            )
            .unwrap();
            assert_eq!(request["key"], expected_key);
            let response = if request["operation"] == "decrypt-managed-batch" {
                let entries: Vec<Value> =
                    serde_json::from_str(request["value"].as_str().unwrap()).unwrap();
                let mut batch = vec![response];
                for _ in 1..entries.len() {
                    batch.push(responses.next().expect("missing batch response"));
                }
                match batch.into_iter().collect::<Result<Vec<_>, _>>() {
                    Ok(values) => {
                        json!({"ok":true,"values_base64":values.into_iter().map(|v| B64.encode(v)).collect::<Vec<_>>()})
                    }
                    Err(error) => json!({"ok":false,"error":error}),
                }
            } else {
                assert_eq!(request["operation"], "decrypt-managed");
                match response {
                    Ok(bytes) => json!({"ok":true,"value_base64":B64.encode(bytes)}),
                    Err(error) => json!({"ok":false,"error":error}),
                }
            };
            requests.push(request);
            seccy_core::agent::write_frame(&mut stream, &serde_json::to_vec(&response).unwrap())
                .unwrap();
        }
        fs::remove_file(socket).unwrap();
        requests
    })
}
#[test]
fn identity_flags_and_environment_precedence_are_strict() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let dir = dir.path();
    initialize(dir);
    set(dir, "TOKEN", b"secret");
    let server = mock_agent(dir, vec![Ok(b"secret".to_vec()); 4]);
    for args in [
        vec!["s", "get", "TOKEN", "-i", "test-key"],
        vec!["s", "-i", "test-key", "get", "TOKEN"],
        vec!["s", "get", "TOKEN", "--identity", "test-key"],
    ] {
        let output = cmd(dir).args(args).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"secret");
    }
    let output = cmd(dir)
        .env("SECCY_IDENTITY", "test-key")
        .args(["s", "get", "TOKEN", "-i", "missing-key"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"secret");
    assert_eq!(server.join().unwrap().len(), 4);
    // Neither an unknown selection nor an empty environment value may fall back.
    for selected in ["missing-key", "", " "] {
        let output = cmd(dir)
            .env("SECCY_IDENTITY", selected)
            .args(["s", "get", "TOKEN", "-i", "test-key", "--json"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        let body: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(body["ok"], false);
        assert!(!String::from_utf8_lossy(&output.stdout).contains("value_base64"));
    }
}

#[test]
fn public_only_set_list_query_and_binary_get() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let dir = dir.path();
    let public = initialize(dir);
    let bytes = b"do-not-log-this\0\xff\n\n";
    set(dir, "TOKEN", bytes);
    let text = fs::read_to_string(dir.join("seccy.toml")).unwrap();
    assert!(!text.contains("do-not-log-this"));
    assert!(text.contains(&public));
    assert_eq!(
        fs::metadata(dir.join("seccy.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let listing = ok(cmd(dir).args(["s", "list", "--json"]).output().unwrap());
    assert_eq!(listing["secrets"][0]["name"], "TOKEN");
    assert!(listing["secrets"][0].get("value").is_none());
    let query = cmd(dir)
        .args(["s", "list", "--jq-raw", ".secrets[0].name"])
        .output()
        .unwrap();
    assert_eq!(query.stdout, b"TOKEN\n");
    let server = mock_agent(dir, vec![Ok(bytes.to_vec()), Ok(bytes.to_vec())]);
    let raw = cmd(dir).args(["s", "get", "TOKEN"]).output().unwrap();
    assert!(raw.status.success(), "{raw:?}");
    assert_eq!(raw.stdout, bytes);
    let result = ok(cmd(dir)
        .args(["s", "get", "TOKEN", "--json"])
        .output()
        .unwrap());
    assert_eq!(result["value_base64"], B64.encode(bytes));
    let requests = server.join().unwrap();
    let entry: Value = serde_json::from_str(requests[0]["value"].as_str().unwrap()).unwrap();
    assert_eq!(
        Path::new(entry["source"].as_str().unwrap())
            .canonicalize()
            .unwrap(),
        dir.join("seccy.toml").canonicalize().unwrap()
    );
    assert_eq!(
        entry["aliases"][envelope::fingerprint(&public).unwrap()],
        "mac"
    );
    let logs = fs::read_to_string(dir.join("state/seccy/logs/seccy.jsonl")).unwrap();
    assert!(!logs.contains("do-not-log-this"));
    assert!(!logs.contains(&B64.encode(bytes)));
}
#[test]
fn exec_selection_all_arguments_exit_status_and_auth_failure() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let dir = dir.path();
    initialize(dir);
    set(dir, "FIRST", b"a");
    set(dir, "SECOND", b"b");
    let server = mock_agent(dir, vec![Ok(b"selected".to_vec())]);
    let out = cmd(dir)
        .args([
            "s",
            "x",
            "FIRST",
            "--",
            "/bin/sh",
            "-c",
            "test \"$FIRST\" = selected && test -z \"${SECOND+x}\"; exit 23",
        ])
        .env_remove("SECOND")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(23), "{out:?}");
    server.join().unwrap();
    let server = mock_agent(dir, vec![Ok(b"a".to_vec()), Ok(b"b".to_vec())]);
    let out = cmd(dir)
        .args([
            "s",
            "exec",
            "--",
            "/bin/sh",
            "-c",
            "test \"$FIRST$SECOND\" = ab",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 1, "exec must use one authorization request");
    let entries: Value = serde_json::from_str(requests[0]["value"].as_str().unwrap()).unwrap();
    assert_eq!(entries[0]["name"], "FIRST");
    assert_eq!(entries[1]["name"], "SECOND");
    assert_eq!(entries[1]["aliases"][identity().fingerprint], "mac");
    for responses in [
        vec![Ok(b"a".to_vec()), Err("cancelled")],
        vec![Ok(b"a".to_vec()), Ok(b"invalid\0value".to_vec())],
    ] {
        let server = mock_agent(dir, responses);
        let out = cmd(dir)
            .args([
                "s",
                "x",
                "FIRST",
                "SECOND",
                "--",
                "/usr/bin/touch",
                "SHOULD_NOT_EXIST",
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(!dir.join("SHOULD_NOT_EXIST").exists());
        assert_eq!(server.join().unwrap().len(), 1);
    }
}
#[test]
fn nested_exec_reuses_inherited_values_without_another_agent_request() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let dir = dir.path();
    initialize(dir);
    set(dir, "TOKEN", b"secret");
    set(dir, "EMPTY", b"");
    // The mock closes after the outer batch. Any nested decryption must fail.
    let server = mock_agent(dir, vec![Ok(Vec::new()), Ok(b"secret\xff\n".to_vec())]);
    let out = cmd(dir)
        .args(["s", "exec", "--"])
        .arg(env!("CARGO_BIN_EXE_seccy"))
        .args(["s", "exec", "--"])
        .arg(env!("CARGO_BIN_EXE_seccy"))
        .args([
            "s",
            "exec",
            "TOKEN",
            "EMPTY",
            "--",
            "/bin/sh",
            "-c",
            "test \"${EMPTY+x}\" = x && test -z \"$EMPTY\" && printf '%s' \"$TOKEN\"",
        ])
        .env_remove("__SECCY_TOKEN__")
        .env_remove("__SECCY_EMPTY__")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"secret\xff\n");
    assert_eq!(server.join().unwrap().len(), 1);
}

fn exec_fingerprint(dir: &Path, name: &str) -> String {
    use sha2::{Digest, Sha256};
    let data: toml::Value =
        toml::from_str(&fs::read_to_string(dir.join("seccy.toml")).unwrap()).unwrap();
    format!(
        "sha256:{:x}",
        Sha256::digest(data["secrets"][name]["value"].as_str().unwrap())
    )
}

#[test]
fn profile_membership_migrates_without_rewrapping_and_secret_overrides_win() {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let tmp = tempfile::tempdir_in("/tmp").unwrap();
    let dir = tmp.path();
    let path = dir.join("seccy.toml");
    let primary = envelope::from_identity(&identity()).unwrap();
    let low = envelope::recipient(
        p256::SecretKey::from_slice(&[2; 32])
            .unwrap()
            .public_key()
            .to_encoded_point(false)
            .as_bytes(),
    )
    .unwrap();
    let old = envelope::encrypt("PINNED", b"old", std::slice::from_ref(&primary), |_, _| {
        Ok("old-wrap".into())
    })
    .unwrap();
    fs::write(&path,format!("[recipients]\nprimary={primary:?}\n[secrets.PINNED]\nrecipients=['primary']\nvalue={old:?}\n")).unwrap();
    let read = || toml::from_str::<toml::Value>(&fs::read_to_string(&path).unwrap()).unwrap();
    let add = |profile, alias, public: &str| {
        ok(cmd(dir)
            .args([
                "s",
                "recipients",
                "add",
                alias,
                public,
                "-p",
                profile,
                "--json",
            ])
            .output()
            .unwrap());
    };
    add("read-only", "low", &low);
    add("read-only", "low", &low);
    let d = read();
    assert_eq!(d["secrets"]["PINNED"]["value"].as_str(), Some(old.as_str()));
    assert_eq!(
        d["profiles"]["default"]["recipients"].as_array().unwrap(),
        &[toml::Value::from("primary")]
    );
    assert_eq!(
        d["profiles"]["read-only"]["recipients"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    fs::write(dir.join("input"), "replacement").unwrap();
    let write = |profile, name| {
        ok(cmd(dir)
            .args([
                "s",
                "set",
                name,
                "-p",
                profile,
                "--from-file",
                "input",
                "--json",
            ])
            .output()
            .unwrap())
    };
    write("default", "SHARED");
    write("read-only", "SHARED");
    let d = read();
    let addressed = |entry: &toml::Value, name, public: &str| {
        envelope::Envelope::parse(entry["value"].as_str().unwrap(), name)
            .unwrap()
            .matches(&[public.to_owned()])
            .unwrap();
    };
    addressed(&d["secrets"]["SHARED"], "SHARED", &primary);
    addressed(
        &d["profiles"]["read-only"]["secrets"]["SHARED"],
        "SHARED",
        &low,
    );
    assert!(
        d["profiles"]["read-only"]["secrets"]["SHARED"]
            .get("recipients")
            .is_none()
    );
    add("default", "low", &low);
    write("default", "PINNED");
    ok(cmd(dir)
        .env("NEW", "reset")
        .args([
            "s",
            "reset",
            "PINNED",
            "--from-env",
            "NEW",
            "--yes",
            "--json",
        ])
        .output()
        .unwrap());
    addressed(&read()["secrets"]["PINNED"], "PINNED", &primary);
    let out = cmd(dir)
        .args(["s", "remove", "SHARED", "-p", "read-only"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(read()["secrets"].get("SHARED").is_some());
    // An inline named profile has a different write policy but can explicitly
    // pin one of its secrets to primary, including through re-encryption.
    let mut doc = fs::read_to_string(&path)
        .unwrap()
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
    doc["profiles"]["inline"] = toml_edit::value(toml_edit::InlineTable::new());
    doc["profiles"]["inline"]["recipients"] =
        toml_edit::value(["low"].into_iter().collect::<toml_edit::Array>());
    fs::write(&path, doc.to_string()).unwrap();
    write("inline", "PINNED");
    let mut doc = fs::read_to_string(&path)
        .unwrap()
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
    doc["profiles"]["inline"]["secrets"]["PINNED"]["recipients"] =
        toml_edit::value(["primary"].into_iter().collect::<toml_edit::Array>());
    fs::write(&path, doc.to_string()).unwrap();
    write("inline", "PINNED");
    let root = read()["secrets"].clone();
    let server = mock_agent(dir, vec![Ok(b"replacement".to_vec())]);
    ok(cmd(dir)
        .args(["s", "reencrypt", "-p", "inline", "--json"])
        .output()
        .unwrap());
    server.join().unwrap();
    let after = read();
    assert_eq!(after["secrets"], root);
    addressed(
        &after["profiles"]["inline"]["secrets"]["PINNED"],
        "PINNED",
        &primary,
    );
}

#[test]
fn bundles_compose_with_profiles_global_scope_and_exec_shortcuts() {
    let tmp = tempfile::tempdir_in("/tmp").unwrap();
    let dir = tmp.path();
    let public = envelope::from_identity(&identity()).unwrap();
    initialize(dir);
    set(dir, "PROJECT_ONLY", b"project");
    let global = dir.join("config/seccy/secrets.toml");
    ok(cmd(dir)
        .args([
            "s",
            "recipients",
            "add",
            "mac",
            &public,
            "-g",
            "-p",
            "read-only",
            "--json",
        ])
        .output()
        .unwrap());
    fs::write(dir.join("input"), "test").unwrap();
    for name in ["TOKEN", "ID"] {
        ok(cmd(dir)
            .args([
                "s",
                "set",
                "-g",
                "-p",
                "read-only",
                name,
                "--from-file",
                "input",
                "--json",
            ])
            .output()
            .unwrap());
    }
    fs::OpenOptions::new().append(true).open(&global).unwrap().write_all(b"\n[profiles.read-only.bundles.gh]\nsecrets=['TOKEN:GH_TOKEN']\n[profiles.read-only.bundles.more]\nsecrets=['ID', 'TOKEN:GH_TOKEN']\n[bundles.root]\nsecrets=['PROJECT_ONLY']\n").unwrap();
    for args in [
        vec!["exec", "--bundles", "gh,more"],
        vec!["x", "-b", "gh", "--bundle", "more"],
        vec!["s", "exec", "-b", "gh,more"],
    ] {
        let server = mock_agent_mode(
            dir,
            vec![Ok(b"token".to_vec()), Ok(b"id".to_vec())],
            Mode::Notify,
        );
        let out = cmd(dir)
            .args(args)
            .args([
                "-g",
                "-p",
                "read-only",
                "TOKEN:GH_TOKEN",
                "--",
                "/bin/sh",
                "-ec",
                "test \"$GH_TOKEN:$ID\" = 'token:id' && test -z \"${PROJECT_ONLY+x}${TOKEN+x}\"",
            ])
            .env_remove("TOKEN")
            .env_remove("PROJECT_ONLY")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(server.join().unwrap().len(), 1);
    }
    for (profile, bundle) in [("default", "gh"), ("read-only", "root"), ("typo", "gh")] {
        let out = cmd(dir)
            .args([
                "x",
                "-g",
                "-p",
                profile,
                "-b",
                bundle,
                "--",
                "/usr/bin/touch",
                "started",
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(!dir.join("started").exists());
    }
}

#[test]
fn nested_aliases_follow_the_source_and_detect_slot_changes() {
    let tmp = tempfile::tempdir_in("/tmp").unwrap();
    let dir = tmp.path();
    initialize(dir);
    set(dir, "PERSONAL", b"personal");
    set(dir, "ACCOUNT", b"account");
    let server = mock_agent(
        dir,
        vec![
            Ok(b"personal".to_vec()),
            Ok(b"account".to_vec()),
            Ok(b"personal".to_vec()),
            Ok(b"new".to_vec()),
        ],
    );
    let out = cmd(dir).env_remove("PERSONAL")
        .args(["s", "exec", "PERSONAL:ACCOUNT", "--", "/bin/sh", "-ec", r#"
            test -z "${PERSONAL+x}" && test "$ACCOUNT" = personal
            "$1" s exec PERSONAL PERSONAL:COPY -- /bin/sh -ec 'test "$PERSONAL:$COPY" = personal:personal'
            "$1" s exec PERSONAL:ACCOUNT -- /bin/sh -ec 'test "$ACCOUNT" = personal'
            "$1" s exec ACCOUNT -- /bin/sh -ec 'test "$ACCOUNT" = account'
            ACCOUNT=overwritten "$1" s exec PERSONAL -- /bin/sh -ec 'test "$PERSONAL" = personal'
            printf new | "$1" s set PERSONAL --from-stdin
            "$1" s exec PERSONAL:ACCOUNT -- /bin/sh -ec 'test "$ACCOUNT" = new'
        "#, "sh", env!("CARGO_BIN_EXE_seccy")]).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let requested: Vec<String> = server
        .join()
        .unwrap()
        .into_iter()
        .map(|r| {
            let entries: Vec<Value> = serde_json::from_str(r["value"].as_str().unwrap()).unwrap();
            assert_eq!(entries.len(), 1);
            entries[0]["name"].as_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(requested, ["PERSONAL", "ACCOUNT", "PERSONAL", "PERSONAL"]);
}

#[test]
fn exec_rejects_invalid_and_colliding_bindings() {
    let tmp = tempfile::tempdir_in("/tmp").unwrap();
    let dir = tmp.path();
    initialize(dir);
    set(dir, "A", b"a");
    set(dir, "B", b"b");
    for (specs, error) in [
        (vec!["A:", "B"], "invalid environment variable name"),
        (vec!["A:B:C"], "invalid environment variable name"),
        (vec!["A:__SECCY_B__"], "reserved exec fingerprint namespace"),
        (vec!["A:B", "B"], "duplicate exec destination"),
        (vec!["UNKNOWN:A"], "unknown secret"),
    ] {
        let out = cmd(dir)
            .args(["s", "exec"])
            .args(specs)
            .args(["--", "/usr/bin/touch", "SHOULD_NOT_EXIST"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(error),
            "{out:?}"
        );
        assert!(!dir.join("SHOULD_NOT_EXIST").exists());
    }
}

#[test]
fn exec_batches_only_cache_misses_and_refreshes_markers() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let dir = dir.path();
    initialize(dir);
    set(dir, "FIRST", b"a");
    set(dir, "SECOND", b"b");
    let first = exec_fingerprint(dir, "FIRST");
    let second = exec_fingerprint(dir, "SECOND");
    let server = mock_agent(dir, vec![Ok(b"fresh".to_vec())]);
    let out = cmd(dir)
        .args([
            "s",
            "exec",
            "--",
            "/bin/sh",
            "-c",
            "test \"$FIRST\" = inherited && test \"$SECOND\" = fresh && printf '%s' \"$__SECCY_SECOND__\"",
        ])
        .env("FIRST", "inherited")
        .env("__SECCY_FIRST__", &first)
        .env("SECOND", "stale")
        .env("__SECCY_SECOND__", "mismatched")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, second.as_bytes());
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 1);
    let entries: Value = serde_json::from_str(requests[0]["value"].as_str().unwrap()).unwrap();
    assert_eq!(entries.as_array().unwrap().len(), 1);
    assert_eq!(entries[0]["name"], "SECOND");
}

#[test]
fn exec_decrypts_when_value_marker_or_source_does_not_match() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let dir = dir.path();
    initialize(dir);
    set(dir, "TOKEN", b"secret");
    let original = exec_fingerprint(dir, "TOKEN");
    for case in ["missing value", "missing marker", "changed source"] {
        if case == "changed source" {
            // Even encrypting the same plaintext again changes its source fingerprint.
            set(dir, "TOKEN", b"secret");
            assert_ne!(exec_fingerprint(dir, "TOKEN"), original);
        }
        let server = mock_agent(dir, vec![Ok(b"decrypted".to_vec())]);
        let mut command = cmd(dir);
        command
            .args([
                "s",
                "exec",
                "TOKEN",
                "--",
                "/bin/sh",
                "-c",
                "test \"$TOKEN\" = decrypted && printf '%s' \"$__SECCY_TOKEN__\"",
            ])
            .env("TOKEN", "stale")
            .env("__SECCY_TOKEN__", &original);
        if case == "missing value" {
            command.env_remove("TOKEN");
        } else if case == "missing marker" {
            command.env_remove("__SECCY_TOKEN__");
        }
        let out = command.output().unwrap();
        assert!(out.status.success(), "{case}: {out:?}");
        assert_eq!(out.stdout, exec_fingerprint(dir, "TOKEN").as_bytes());
        assert_eq!(server.join().unwrap().len(), 1);
    }
}

#[test]
fn exec_rejects_secret_names_in_the_marker_namespace() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let dir = dir.path();
    initialize(dir);
    set(dir, "__SECCY_TOKEN__", b"value");
    let out = cmd(dir)
        .args(["s", "exec", "--", "/usr/bin/touch", "SHOULD_NOT_EXIST"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("reserved exec fingerprint namespace"));
    assert!(!dir.join("SHOULD_NOT_EXIST").exists());
}

#[test]
fn migrate_file_using_retired_generation_after_enrolling_replacement() {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use seccy_core::{Config, state::State, storage::Paths};

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let file = dir.join("seccy.toml");
    let paths = Paths::resolve(Some(dir), |name| match name {
        "XDG_CONFIG_HOME" => Some(dir.join("config")),
        "XDG_STATE_HOME" => Some(dir.join("state")),
        "XDG_RUNTIME_DIR" => Some(dir.join("run")),
        _ => None,
    })
    .unwrap();
    let old = identity().with_name("vault");
    let old_id = old.key_id();
    let old_public = envelope::from_identity(&old).unwrap();
    let point = p256::SecretKey::from_slice(&[2; 32]).unwrap().public_key();
    let new = Identity::new(
        "vault",
        Mode::Prompt,
        point.to_encoded_point(false).as_bytes(),
    )
    .unwrap();
    let new_public = envelope::from_identity(&new).unwrap();
    let add = |label: &str, public: &str| {
        ok(cmd(dir)
            .args([
                "s",
                "recipients",
                "add",
                label,
                public,
                "--secrets",
                "./seccy.toml",
                "--json",
            ])
            .output()
            .unwrap());
    };
    let ciphertexts = |file: &Path| {
        let doc: toml::Value = toml::from_str(&fs::read_to_string(file).unwrap()).unwrap();
        ["FIRST", "SECOND"].map(|name| doc["secrets"][name]["value"].as_str().unwrap().to_owned())
    };
    add("vault", &old_public);
    set(dir, "FIRST", b"a");
    set(dir, "SECOND", b"b");
    let originals = ciphertexts(&file);

    // Model the two hardware bindings after rebuilding and granting enrollment.
    // Public-only add uses the same file enrollment path as `s enroll`.
    fs::create_dir_all(paths.config.parent().unwrap()).unwrap();
    fs::write(&paths.config, "[keys.vault]\nuse='secrets'\n").unwrap();
    let mut state = State::default();
    state
        .overlay(&Config::load(&paths.config).unwrap(), &paths.config)
        .unwrap();
    let active = state.keys.get_mut("vault").unwrap();
    active.public_key = Some(new.public_key.clone());
    active.fingerprint = Some(new.fingerprint.clone());
    active.secrets = true;
    let mut retired = active.clone();
    retired.alias = Some("vault".into());
    retired.retired = true;
    retired.public_key = Some(old.public_key);
    retired.fingerprint = Some(old.fingerprint.clone());
    state.keys.insert(old_id.clone(), retired);
    fs::create_dir_all(&paths.state).unwrap();
    fs::set_permissions(&paths.state, fs::Permissions::from_mode(0o700)).unwrap();
    state.save(&paths).unwrap();
    add("vault-pq", &new_public);
    assert_eq!(ciphertexts(&file), originals);
    let enrolled = fs::read(&file).unwrap();

    let migrate = |operation: &[&str], target: &str, cancel: bool| {
        let server = serve_mock_agent(
            &paths.runtime,
            old_id.clone(),
            vec![
                Ok(b"a".to_vec()),
                if cancel {
                    Err("cancelled")
                } else {
                    Ok(b"b".to_vec())
                },
            ],
        );
        let out = cmd(dir)
            .arg("s")
            .args(operation)
            .args(["--secrets", target, "--identity", &old_id, "--json"])
            .output()
            .unwrap();
        let requests = server.join().unwrap();
        for (request, expected) in requests.iter().zip(&originals) {
            let managed: Value = serde_json::from_str(request["value"].as_str().unwrap()).unwrap();
            assert_eq!(managed["value"], expected.as_str());
        }
        out
    };
    // Both migration choices start from the same old-only ciphertext.
    fs::write(dir.join("transition.toml"), &enrolled).unwrap();
    ok(migrate(&["reencrypt"], "transition.toml", false));
    for (name, value) in ["FIRST", "SECOND"]
        .into_iter()
        .zip(ciphertexts(&dir.join("transition.toml")))
    {
        envelope::Envelope::parse(&value, name)
            .unwrap()
            .matches(&[old_public.clone(), new_public.clone()])
            .unwrap();
    }
    let remove = ["recipients", "remove", "vault"];
    let cancelled = migrate(&remove, "seccy.toml", true);
    assert!(!cancelled.status.success());
    assert!(String::from_utf8_lossy(&cancelled.stdout).contains("cancelled"));
    assert_eq!(fs::read(&file).unwrap(), enrolled);
    ok(migrate(&remove, "seccy.toml", false));
    for (name, value) in ["FIRST", "SECOND"].into_iter().zip(ciphertexts(&file)) {
        envelope::Envelope::parse(&value, name)
            .unwrap()
            .matches(std::slice::from_ref(&new_public))
            .unwrap();
    }
    // The private generation remains enrolled, but no rewritten secret addresses it.
    assert!(State::load(&paths).unwrap().keys[&old_id].secrets);
    let out = cmd(dir)
        .args(["s", "get", "FIRST", "-i", &old_id, "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("no enrolled local key matches"));
}

#[test]
fn reencrypt_failure_is_atomic_and_success_updates_recipients() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let dir = dir.path();
    initialize(dir);
    set(dir, "FIRST", b"a");
    set(dir, "SECOND", b"b");
    let before = fs::read(dir.join("seccy.toml")).unwrap();
    let server = mock_agent(dir, vec![Ok(b"a".to_vec()), Err("cancelled")]);
    let out = cmd(dir)
        .args(["s", "reencrypt", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    server.join().unwrap();
    assert_eq!(fs::read(dir.join("seccy.toml")).unwrap(), before);
    let other_hex = "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc4766997807775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1";
    let other_point: Vec<_> = (0..other_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&other_hex[i..i + 2], 16).unwrap())
        .collect();
    let other = envelope::recipient(&other_point).unwrap();
    ok(cmd(dir)
        .args(["s", "recipients", "add", "other", &other, "--json"])
        .output()
        .unwrap());
    let server = mock_agent(dir, vec![Ok(b"a".to_vec()), Ok(b"b".to_vec())]);
    assert_eq!(
        ok(cmd(dir)
            .args(["s", "reencrypt", "--json"])
            .output()
            .unwrap())["count"],
        2
    );
    server.join().unwrap();
    assert_ne!(fs::read(dir.join("seccy.toml")).unwrap(), before);
    let listing = ok(cmd(dir).args(["s", "list", "--json"]).output().unwrap());
    assert_eq!(listing["secrets"][0]["recipients"], json!(["mac", "other"]));
    let out = cmd(dir)
        .args(["s", "recipients", "remove", "other", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let server = mock_agent(dir, vec![Ok(b"a".to_vec()), Ok(b"b".to_vec())]);
    ok(cmd(dir)
        .args(["s", "recipients", "remove", "mac", "--json"])
        .output()
        .unwrap());
    server.join().unwrap();
    let listing = ok(cmd(dir).args(["s", "list", "--json"]).output().unwrap());
    assert_eq!(listing["secrets"][0]["recipients"], json!(["other"]));
    let out = cmd(dir)
        .args(["s", "get", "FIRST", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("no enrolled local key"));
}
#[test]
fn global_writes_allow_readable_config_directories_but_reject_unsafe_ones() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let dir = dir.path();
    let config = dir.join("config/seccy");
    fs::create_dir_all(&config).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o755)).unwrap();
    let public = envelope::from_identity(&identity()).unwrap();
    ok(cmd(dir)
        .args(["s", "recipients", "add", "-g", "mac", &public, "--json"])
        .output()
        .unwrap());
    ok(cmd(dir)
        .args(["s", "set", "-g", "TEST", "--from-stdin", "--json"])
        .output()
        .unwrap());
    let secrets = config.join("secrets.toml");
    assert_eq!(
        fs::metadata(&config).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(
        fs::metadata(&secrets).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let before = fs::read(&secrets).unwrap();
    for mode in [0o775, 0o757] {
        fs::set_permissions(&config, fs::Permissions::from_mode(mode)).unwrap();
        let output = cmd(dir)
            .args(["s", "set", "-g", "TEST", "--from-stdin", "--json"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(fs::read(&secrets).unwrap(), before);
    }
    fs::set_permissions(&config, fs::Permissions::from_mode(0o755)).unwrap();
    let real = dir.join("real-config");
    fs::rename(&config, &real).unwrap();
    std::os::unix::fs::symlink(&real, &config).unwrap();
    let output = cmd(dir)
        .args(["s", "set", "-g", "TEST", "--from-stdin", "--json"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(fs::read(&secrets).unwrap(), before);
}

#[test]
fn invalid_input_cannot_replace_existing_config() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let dir = dir.path();
    initialize(dir);
    let before = fs::read(dir.join("seccy.toml")).unwrap();
    for args in [
        vec!["s", "set", "BAD-NAME", "--from-stdin", "--json"],
        vec![
            "s",
            "set",
            "GOOD",
            "--from-stdin",
            "--recipient",
            "unknown",
            "--json",
        ],
        vec![
            "s",
            "set",
            "GOOD",
            "--from-stdin",
            "--from-file",
            "missing",
            "--json",
        ],
        vec!["s", "exec", "--json", "--", "true"],
    ] {
        let out = cmd(dir).args(args).output().unwrap();
        assert!(!out.status.success(), "{out:?}");
        assert_eq!(fs::read(dir.join("seccy.toml")).unwrap(), before);
    }
    let input = dir.join("input");
    fs::write(&input, b"file bytes\n").unwrap();
    ok(cmd(dir)
        .args(["s", "set", "FILE_VALUE", "--from-file"])
        .arg(input)
        .arg("--json")
        .output()
        .unwrap());
}

fn write_scope(path: &Path, values: &[(&str, &str)]) -> Value {
    let public = envelope::from_identity(&identity()).unwrap();
    let mut secrets = serde_json::Map::new();
    for (name, value) in values {
        let encrypted = envelope::encrypt(
            name,
            value.as_bytes(),
            std::slice::from_ref(&public),
            seccy_macos::wrap_secret_key,
        )
        .unwrap();
        secrets.insert(
            (*name).into(),
            json!({"recipients":["mac"], "value":encrypted}),
        );
    }
    let data = json!({"recipients":{"mac":public}, "secrets":secrets});
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(path, toml::to_string(&data).unwrap()).unwrap();
    data
}

#[test]
fn hierarchy_and_explicit_short_flags_read_and_update_only_selected_scope() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let root = dir.path().canonicalize().unwrap();
    let parent = root.join("project");
    let cwd = parent.join("nested");
    fs::create_dir_all(&cwd).unwrap();
    let global = cwd.join("config/seccy/secrets.toml");
    let parent_file = parent.join("seccy.toml");
    let local = cwd.join("seccy.toml");
    let global_data = write_scope(&global, &[("ASD", "global"), ("GLOBAL_ONLY", "g")]);
    write_scope(&parent_file, &[("ASD", "parent"), ("PARENT_ONLY", "p")]);
    let local_data = write_scope(&local, &[("ASD", "local"), ("LOCAL_ONLY", "l")]);
    let merged = ok(cmd(&cwd).args(["s", "list", "--json"]).output().unwrap());
    assert_eq!(merged["secrets"].as_array().unwrap().len(), 4);
    assert_eq!(merged["secrets"][0]["source"], local.to_str().unwrap());
    for flag in ["-g", "--global"] {
        let isolated = ok(cmd(&cwd)
            .args(["s", "list", flag, "--json"])
            .output()
            .unwrap());
        assert_eq!(isolated["secrets"].as_array().unwrap().len(), 2);
        assert_eq!(isolated["secrets"][0]["source"], global.to_str().unwrap());
    }
    for flag in ["-s", "--secrets", "--file"] {
        let isolated = ok(cmd(&cwd)
            .args(["s", "list", flag])
            .arg(&parent_file)
            .arg("--json")
            .output()
            .unwrap());
        assert_eq!(isolated["secrets"].as_array().unwrap().len(), 2);
        assert_eq!(
            isolated["secrets"][0]["source"],
            parent_file.to_str().unwrap()
        );
    }
    let server = mock_agent(&cwd, vec![Ok(b"global".to_vec()), Ok(b"local".to_vec())]);
    let out = cmd(&cwd).args(["s", "get", "-g", "ASD"]).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"global");
    let out = cmd(&cwd)
        .args(["s", "get", "-s"])
        .arg(&local)
        .arg("ASD")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"local");
    let requests = server.join().unwrap();
    for (request, expected) in requests.iter().zip([global_data, local_data]) {
        let body: Value = serde_json::from_str(request["value"].as_str().unwrap()).unwrap();
        assert_eq!(body["value"], expected["secrets"]["ASD"]["value"]);
    }
    let before = fs::read(&local).unwrap();
    ok(cmd(&cwd)
        .args(["s", "set", "-g", "NEW", "--from-stdin", "--json"])
        .output()
        .unwrap());
    assert_eq!(fs::read(&local).unwrap(), before);
    let before_global = fs::read(&global).unwrap();
    ok(cmd(&cwd)
        .args(["s", "set", "-s"])
        .arg(&local)
        .args(["NEW_LOCAL", "--from-stdin", "--json"])
        .output()
        .unwrap());
    assert_eq!(fs::read(&global).unwrap(), before_global);
    for args in [
        vec!["s", "set", "ASD", "--from-stdin", "--json"],
        vec!["s", "enroll", "test-key", "--json"],
        vec!["s", "list", "-g", "-s", "other", "--json"],
    ] {
        let output = cmd(&cwd).args(args).output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("--secrets"));
    }
}

// Real controlling-terminal test: /dev/tty must be distinct from piped secret input.
fn pick_file(dir: &Path, args: &[&str], keys: &[u8], input: &[u8]) -> Output {
    use std::{
        io::Read,
        os::fd::{AsRawFd, FromRawFd},
        os::unix::process::CommandExt,
    };
    let mut master = -1;
    let mut slave = -1;
    let mut size = libc::winsize {
        ws_row: 24,
        ws_col: 120,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut size,
            )
        },
        0
    );
    let mut master = unsafe { fs::File::from_raw_fd(master) };
    let slave = unsafe { fs::File::from_raw_fd(slave) };
    let master_fd = master.as_raw_fd();
    let terminal_flags = || {
        let mut attrs = std::mem::MaybeUninit::uninit();
        assert_eq!(unsafe { libc::tcgetattr(master_fd, attrs.as_mut_ptr()) }, 0);
        unsafe { attrs.assume_init() }.c_lflag
    };
    let original_flags = terminal_flags();
    let mut command = cmd(dir);
    command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(slave.try_clone().unwrap()));
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(2, libc::TIOCSCTTY.into(), 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut screen = Vec::new();
    while !String::from_utf8_lossy(&screen).contains("recipients:") {
        let mut poll = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 50) } > 0 {
            let mut buf = [0; 4096];
            let n = master.read(&mut buf).unwrap();
            screen.extend_from_slice(&buf[..n]);
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!(
                "picker did not render: {}",
                String::from_utf8_lossy(&screen)
            );
        }
    }
    assert!(String::from_utf8_lossy(&screen).contains("recipients:"));
    master.write_all(keys).unwrap();
    while child.try_wait().unwrap().is_none() {
        let mut poll = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 10) } > 0 {
            let mut buf = [0; 4096];
            let n = master.read(&mut buf).unwrap();
            screen.extend_from_slice(&buf[..n]);
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!(
                "picker did not complete: {}",
                String::from_utf8_lossy(&screen)
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    // The child may have exited between polls with its final redraw queued.
    let mut ready = libc::pollfd {
        fd: master.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    while unsafe { libc::poll(&mut ready, 1, 0) } > 0 && ready.revents & libc::POLLIN != 0 {
        let mut buf = [0; 4096];
        let n = master.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        screen.extend_from_slice(&buf[..n]);
    }
    assert_eq!(
        terminal_flags(),
        original_flags,
        "picker left tty in raw mode"
    );
    let screen = String::from_utf8_lossy(&screen);
    assert!(
        !screen.contains("\x1b[?1049h")
            && !screen.contains("\x1b[2J")
            && !screen.contains("\x1b[3J")
    );
    assert!(
        screen.contains("\x1b[?25h"),
        "picker did not restore cursor"
    );
    let output = child.wait_with_output().unwrap();
    if !input.is_empty() {
        assert!(output.status.success(), "{screen:?}");
    }
    assert!(
        !output.stdout.contains(&0x1b),
        "picker wrote escapes to stdout"
    );
    output
}

#[test]
fn arrow_picker_isolated_selection_and_cancellation_preserve_other_files() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let cwd = dir.path();
    let global = cwd.join("config/seccy/secrets.toml");
    let local = cwd.join("seccy.toml");
    write_scope(&global, &[("GLOBAL_ONLY", "global")]);
    write_scope(&local, &[("LOCAL_ONLY", "local")]);
    let local_before = fs::read(&local).unwrap();
    let output = pick_file(
        cwd,
        &["s", "set", "PIPED", "--from-stdin"],
        b"\x1b[B\r",
        b"secret input, not picker input",
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read(&local).unwrap(), local_before);
    let global_after = fs::read(&global).unwrap();
    assert!(String::from_utf8_lossy(&global_after).contains("PIPED"));
    assert!(!String::from_utf8_lossy(&global_after).contains("LOCAL_ONLY"));
    assert!(!String::from_utf8_lossy(&global_after).contains("secret input, not picker input"));
    let output = pick_file(cwd, &["s", "recipients", "remove", "mac"], b"\x1b", b"");
    assert!(!output.status.success());
    assert_eq!(fs::read(&local).unwrap(), local_before);
    assert_eq!(fs::read(&global).unwrap(), global_after);
    let output = pick_file(cwd, &["s", "remove", "GLOBAL_ONLY"], b"\x1b[B\x1b[A\r", b"");
    assert!(!output.status.success());
    assert_eq!(fs::read(&global).unwrap(), global_after);
}

#[test]
fn local_overlays_follow_directory_order_and_global_path_is_independent() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let base = dir.path().canonicalize().unwrap();
    let code = base.join("code");
    let project = code.join("project");
    let package = project.join("pkgs/pkg");
    let cwd = package.join("scripts");
    fs::create_dir_all(&cwd).unwrap();
    let global = base.join("custom-secrets.toml");
    let global_local = base.join("custom-secrets.local.toml");
    let b = code.join("seccy.toml");
    let a = code.join("seccy.local.toml");
    let c = project.join("seccy.toml");
    let d = package.join("seccy.local.toml");
    let e = cwd.join("seccy.toml");
    for (path, name) in [
        (&global, "G"),
        (&global_local, "L"),
        (&b, "B"),
        (&a, "A"),
        (&c, "C"),
        (&d, "D"),
        (&e, "E"),
    ] {
        write_scope(path, &[("SHARED", name), (name, name)]);
    }
    for expected in [&e, &d, &c, &a, &b] {
        let out = ok(cmd(&cwd)
            .args(["s", "list", "--json", "--gs"])
            .arg(&global)
            .output()
            .unwrap());
        let shared = out["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == "SHARED")
            .unwrap();
        assert_eq!(shared["source"], expected.to_str().unwrap());
        fs::remove_file(expected).unwrap();
    }
    let key_config = base.join("bootstrap.toml");
    fs::write(&key_config, "[keys.test]\nuse='secrets'").unwrap();
    let out = ok(cmd(&cwd)
        .args(["s", "list", "-g", "--json", "--global-secrets"])
        .arg(&global)
        .arg("-c")
        .arg(&key_config)
        .output()
        .unwrap());
    assert_eq!(out["secrets"].as_array().unwrap().len(), 3);
    let shared = out["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "SHARED")
        .unwrap();
    assert_eq!(shared["source"], global_local.to_str().unwrap());
    let out = ok(cmd(&cwd)
        .args(["s", "list", "--json", "-s"])
        .arg(&global)
        .output()
        .unwrap());
    assert_eq!(out["secrets"].as_array().unwrap().len(), 2);
    let before = fs::read(&global).unwrap();
    let out = cmd(&cwd)
        .args(["s", "set", "NEW", "-g", "--from-stdin", "--json", "--gs"])
        .arg(&global)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(fs::read(&global).unwrap(), before);
    ok(cmd(&cwd)
        .args(["s", "set", "NEW", "--from-stdin", "--json", "-s"])
        .arg(&global_local)
        .output()
        .unwrap());
    assert_eq!(fs::read(&global).unwrap(), before);
}

#[test]
fn reset_accepts_global_and_explicit_scope_without_exposing_values() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let cwd = dir.path();
    let global = cwd.join("config/seccy/secrets.toml");
    let local = cwd.join("seccy.toml");
    write_scope(&global, &[("GLOBAL", "global plaintext")]);
    write_scope(&local, &[("LOCAL", "local plaintext")]);
    let before = fs::read(&local).unwrap();
    let global_before = fs::read(&global).unwrap();
    for scope in [vec!["--global"], vec!["--secrets", local.to_str().unwrap()]] {
        let output = cmd(cwd)
            .args(["secrets", "reset", "--json"])
            .args(&scope)
            .args(["--yes", "--recipient", "missing"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(fs::read(&local).unwrap(), before);
        assert_eq!(fs::read(&global).unwrap(), global_before);
    }
}

#[test]
fn reset_named_secret_from_environment_preserves_other_values_and_rejects_missing_input() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let cwd = dir.path();
    let file = cwd.join("seccy.toml");
    write_scope(&file, &[("FIRST", "old"), ("SECOND", "keep")]);
    let before = fs::read(&file).unwrap();
    for args in [
        vec!["s", "reset", "--from-env", "NEW_TOKEN", "--yes", "--json"],
        vec![
            "s",
            "reset",
            "FIRST",
            "--from-env",
            "MISSING_TOKEN",
            "--yes",
            "--json",
        ],
        vec![
            "s",
            "reset",
            "UNKNOWN",
            "--from-env",
            "NEW_TOKEN",
            "--yes",
            "--json",
        ],
    ] {
        let output = cmd(cwd)
            .args(args)
            .env("NEW_TOKEN", "replacement")
            .env_remove("MISSING_TOKEN")
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(fs::read(&file).unwrap(), before);
    }
    let old: toml::Value = toml::from_str(std::str::from_utf8(&before).unwrap()).unwrap();
    for replacement in ["replacement-from-env\n", ""] {
        let output = cmd(cwd)
            .args([
                "s",
                "reset",
                "FIRST",
                "--from-env",
                "NEW_TOKEN",
                "--yes",
                "--json",
            ])
            .env("NEW_TOKEN", replacement)
            .output()
            .unwrap();
        assert_eq!(ok(output)["count"], 1);
        let new: toml::Value = toml::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(new["secrets"]["SECOND"], old["secrets"]["SECOND"]);
        assert_ne!(new["secrets"]["FIRST"], old["secrets"]["FIRST"]);
        let logs = fs::read_to_string(cwd.join("state/seccy/logs/seccy.jsonl")).unwrap();
        assert!(!logs.contains("replacement-from-env"));
        assert!(!logs.contains(&B64.encode(b"replacement-from-env\n")));
    }
}
