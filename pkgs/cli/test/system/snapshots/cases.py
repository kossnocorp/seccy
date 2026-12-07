"""Presentation scenarios. Each entry describes an invocation, not its output."""
from dataclasses import dataclass
import base64
import shlex


@dataclass
class Case:
    name: str
    args: list
    state: str = "empty"
    width: int = 100
    status: int = 0
    stdin: str = ""
    # Each action waits for a rendered marker, then sends literal terminal keys.
    keys: tuple = ()
    frame: bool = False
    agent: bool = False
    devices: str = "connected"
    service: str = ""


cases = []


def case(name, command, state="empty", **options):
    cases.append(Case(name, shlex.split(command), state, **options))


case("cli-help", "--help")
case("cli-unknown-command", "nonsense", status=2)
case("config-inspect", "config inspect", "config")
for name, width, devices in [
    ("available", 132, "connected"), ("compact", 80, "connected"),
    ("narrow", 28, "connected"), ("unavailable", 132, "absent"),
]:
    case("providers-algorithms-" + name, "providers algorithms", width=width, devices=devices)
case("providers-list-available", "providers list", "piv")
case("providers-list-json", "providers list --json", "piv")
case("providers-list-empty", "providers list", devices="absent")
case("providers-provision-attach", "providers provision travel", "piv", keys=(("[y/N]", "yes\n"),))
case("providers-provision-insert-key", "providers provision travel", "piv", devices="absent",
     keys=(("q to cancel]", "q\n"),), status=1)

case("keys-add", "keys add laptop --use secrets")
case("keys-list-empty", "keys list")
case("keys-list-pending", "keys list", "config", width=180)
case("keys-list-provisioned", "keys list", "provisioned", width=180)
case("keys-list-retired", "keys list --retired", "rotated", width=220)
case("keys-get", "keys get laptop", "provisioned", width=180)
case("keys-get-fingerprint", "keys get laptop --jq-raw .key.fingerprint", "provisioned")
case("keys-provision", "keys provision", "config")
case("keys-rebuild-empty", "keys rebuild")
case("keys-rebuild-confirmed", "keys rebuild laptop -y", "provisioned")
case("keys-sync", "keys sync", "provisioned", width=180)
case("keys-remove-confirmed", "keys remove laptop -y", "provisioned")
case("keys-remove-cancelled", "keys remove laptop", "provisioned", keys=(("[y/N]", "n\n"),), status=1)
case("keys-purge", "keys purge -y", "provisioned")

case("agent-ready", "agent")
case("encrypt-success", "encrypt laptop", "provisioned", stdin="example")
case("decrypt-success", "decrypt laptop", "provisioned", stdin="fixture:ZXhhbXBsZQo=", agent=True)
case("crypto-check-available", "crypto-check laptop", "provisioned", agent=True)
case("crypto-check-verified", "crypto-check laptop --verify", "provisioned", agent=True)
case("crypto-check-offline", "crypto-check laptop", status=1)

case("secrets-piv-recipients", "secrets piv-recipients")
case("secrets-enroll", "secrets enroll laptop", "provisioned")
case("secrets-enroll-select", "secrets enroll", "provisioned",
     keys=(("> ", ""),), frame=True, width=125)
case("secrets-enroll-selected", "secrets enroll", "provisioned",
     keys=(("> ", " "), ("[x]", "")), frame=True, width=125)
case("secrets-list", "secrets list", "secrets")
case("secrets-set-saved", "secrets set TOKEN --from-stdin", "enrolled", stdin="example")
case("secrets-set-secret-entry", "secrets set TOKEN", "enrolled",
     keys=(("Secret: ", "example\n"),))
case("secrets-set-select", "secrets set", "secrets", keys=(("> ", ""),), frame=True)
case("secrets-set-filtered", "secrets set", "secrets",
     keys=(("> ", "K"), ("> T", "")), frame=True)
case("secrets-get", "secrets get TOKEN", "secrets", agent=True)
case("secrets-exec", "secrets exec TOKEN -- /usr/bin/printenv TOKEN", "secrets", agent=True)
case("secrets-remove", "secrets remove TOKEN", "secrets")
case("secrets-reset", "secrets reset TOKEN --from-env EXAMPLE -y", "secrets")
case("secrets-reencrypt", "secrets reencrypt", "secrets", agent=True)
case("secrets-recipients-list", "secrets recipients list", "enrolled")
point = bytes.fromhex("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
case("secrets-recipients-add", "secrets recipients add backup seccy-se1:" + base64.b64encode(point).decode())
case("secrets-recipients-remove", "secrets recipients remove laptop", "enrolled")

case("wrappers-list", "wrappers list", "wrapper", width=160)
case("wrappers-add", "wrappers add deploy --cmd /usr/bin/printenv --secrets TOKEN", "secrets")
case("wrappers-active", "wrappers active", "wrapper")
case("wrappers-activate", "wrappers activate deploy", "wrapper")
case("wrappers-deactivate", "wrappers deactivate deploy", "wrapper")
case("wrappers-reset", "wrappers reset")
case("wrappers-run", "wrappers run deploy -- TOKEN", "wrapper", agent=True)
for shell in ["bash", "fish", "zsh", "nu", "elvish", "xonsh", "pwsh"]:
    case("activate-" + shell, "activate " + shell)
case("shell-session", "shell laptop --command 'echo session-ready'", "provisioned")
case("init-devices", "init --list")
case("init-enrolled", "init --device /dev/hidraw1")
case("fnox-init", "fnox init")
case("fnox-info-installed", "fnox info", "fnox")
case("fnox-info-missing", "fnox info", status=1)
case("service-install", "service install")
case("service-uninstall", "service uninstall", "installed", service="running")
case("service-restart", "service restart", "installed", service="running")
case("service-status-stopped", "service status")
case("service-status-running", "service status", "installed", service="running")
for forge in ["gh", "glab"]:
    case(forge + "-sync-current", forge + " sync --cmd snapshot-forge")
    case(forge + "-sync-changes", forge + " sync --cmd snapshot-forge -y", "provisioned")
