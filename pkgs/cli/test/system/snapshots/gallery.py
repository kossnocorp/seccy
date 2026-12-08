"""Check fixture output at fixed widths, or inspect it live at the terminal's width."""
import argparse
import base64
import contextlib
import difflib
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
import tty

from cases import cases

HERE = Path(__file__).resolve().parent
CONFIG = """[keys.laptop]
mode = "prompt"
use = ["secrets", "ssh-auth"]
forge = ["github", "gitlab"]
"""


@contextlib.contextmanager
def fixture(binary, case):
    # Short names fit Unix socket limits; identical-length names also keep line
    # wrapping stable. No ambient SECCY_*, XDG_*, agent or shell environment.
    with tempfile.TemporaryDirectory(prefix="s", dir="/tmp") as tmp, contextlib.ExitStack() as stack:
        home = Path(tmp).resolve()
        # Secret-file discovery walks to /. Never inherit a real configuration
        # above the fixture (including wrappers defined in it).
        for parent in home.parents:
            for name in ("seccy.toml", "seccy.local.toml"):
                if os.path.lexists(parent / name):
                    raise RuntimeError(f"fixture would inherit {parent / name}")
        cwd = home / "work"
        cwd.mkdir()
        (home / ".gallery").touch()
        exe = home / "Seccy.app/Contents/MacOS/seccy"
        exe.parent.mkdir(parents=True)
        try:
            os.link(binary, exe)
        except OSError:
            shutil.copy2(binary, exe)
        env = dict(HOME=str(home), SECCY_SNAPSHOT_HOME=str(home), XDG_RUNTIME_DIR=str(home / "run"),
                   PATH=f"{HERE}/stubs:/usr/bin:/bin", SHELL="/bin/bash", TERM="xterm-256color",
                   LC_ALL="C", EXAMPLE="replacement", TMPDIR=str(home),
                   GALLERY_DEVICES=case.devices, GALLERY_SERVICE=case.service)
        args = dict(cwd=cwd, env=env)

        def setup(*words, data=""):
            result = subprocess.run([exe, *words], input=data, capture_output=True, text=True,
                                    timeout=10, **args)
            if result.returncode:
                raise RuntimeError(f"setup {words}: {result.stderr}{result.stdout}")

        state = case.state
        if state in {"config", "provisioned", "rotated", "enrolled", "secrets", "wrapper", "piv"}:
            config = home / ".config/seccy/config.toml"
            config.parent.mkdir(parents=True, mode=0o700)
            config.write_text('[keys.travel]\nkind="piv"\nuse="secrets"\n' if state == "piv" else CONFIG)
        if state in {"provisioned", "rotated", "enrolled", "secrets", "wrapper"}:
            setup("keys", "provision")
        if state == "rotated":
            setup("keys", "rebuild", "laptop", "-y")
        if state in {"enrolled", "secrets", "wrapper"}:
            setup("secrets", "enroll", "laptop")
        if state in {"secrets", "wrapper"}:
            for key, value in [("ENDPOINT", "example.invalid"), ("TOKEN", "example")]:
                setup("secrets", "set", key, "--from-stdin", data=value)
        if state == "wrapper":
            setup("wrappers", "add", "deploy", "--cmd", "/usr/bin/printenv", "--secrets", "TOKEN")
        if state == "fnox":
            setup("fnox", "init")
        if state == "installed":
            setup("service", "install")
        if case.agent:
            agent = subprocess.Popen([exe, "agent", "--json"], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, **args)
            def stop():
                agent.terminate()
                try:
                    agent.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    agent.kill()
                    agent.wait()
            stack.callback(stop)
            if not select.select([agent.stdout], [], [], 5)[0] or not agent.stdout.readline():
                raise RuntimeError("fixture agent did not start")
        yield exe, args, home


def capture(exe, args, case, width):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, width, 0, 0))
    # Capture the CLI's own line endings. Darwin's PTY can insert a second CR
    # when an ONLCR expansion straddles an output-queue boundary.
    attrs = termios.tcgetattr(slave)
    attrs[1] &= ~termios.ONLCR
    termios.tcsetattr(slave, termios.TCSANOW, attrs)

    def controlling_tty():
        os.setsid()
        fcntl.ioctl(1, termios.TIOCSCTTY, 0)

    proc = subprocess.Popen([exe, *case.args], stdout=slave, stderr=slave,
                            stdin=slave if case.keys else subprocess.PIPE,
                            preexec_fn=controlling_tty, **args)
    os.close(slave)
    if proc.stdin:
        proc.stdin.write(case.stdin.encode())
        proc.stdin.close()
    data = bytearray()
    actions = iter(case.keys)
    action = next(actions, None)
    mark = 0
    try:
        deadline = time.monotonic() + 10
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
                raise RuntimeError(f"timed out waiting for {action}: {bytes(data)!r}")
            try:
                chunk = os.read(master, 65536)
            except OSError as err:
                if err.errno != errno.EIO:
                    raise
                chunk = b""
            if not chunk:
                break
            data.extend(chunk)
            if case.args == ["agent"] and b"Secrets socket:" in data:
                proc.terminate()
            if action and action[0] in plain(bytes(data[mark:])):
                if not action[1] and case.frame:
                    # Wait for the complete redraw (the marker can be in its first row).
                    while select.select([master], [], [], 0.05)[0]:
                        data.extend(os.read(master, 65536))
                    return last_frame(data.decode())
                os.write(master, action[1].encode())
                mark = len(data)
                action = next(actions, None)
        text = data.decode().replace("\r\n", "\n")
        if proc.wait(timeout=2) != case.status or action:
            raise RuntimeError(f"exit {proc.returncode}, waiting for {action}:\n{text}")
        return text
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
        os.close(master)


def plain(data):
    return re.sub(r"\x1b\[[\d;?]*[a-zA-Z]", "", data.decode(errors="replace"))


def last_frame(transcript):
    # Inline writes a complete frame, erasing its own rows before each redraw.
    # Extract only its paint, never replay the cursor/erase instructions in cat.
    frame = re.split(r"\x1b\[(?:2K|\?25l)", transcript)[-1]
    frame = frame.replace("\r\n", "\n").strip("\r\n")
    return frame + "\n"


def normalize(text, home):
    # Only volatile fixture paths are normalized. Preserve trailing spaces,
    # blank lines and missing final newlines in real command output.
    stable = "/private/tmp/seccydemo"
    if text.startswith("_seccy_apply "):
        token = text.split()[1]
        state = base64.urlsafe_b64decode(token + "===")
        text = text.replace(token, base64.urlsafe_b64encode(
            state.replace(str(home).encode(), stable.encode())).decode().rstrip("="))
    text = text.replace(str(home), stable)
    return re.sub(re.escape(stable) + r"/sc-[\w]+", stable + "/sc-session", text)


def border(width, *, label="", scenario="", footer=False):
    left, right = ("└", "┘") if footer else ("┌", "┐")
    prefix = left + "─ " if label else left
    suffix = " " + scenario if scenario else ""
    length = len(prefix + label + suffix + right) + bool(label)
    # Keep long labels intact; place the right corner in the last column.
    padding = -length % width
    tail = (" " if label else "") + "─" * padding + right
    rule = f"\x1b[90m{prefix}"
    if label:
        rule += f"\x1b[0;1;93m{label}"
    if scenario:
        rule += f"\x1b[1;90m{suffix}"
    rule += f"\x1b[0;90m{tail}\x1b[0m"
    return rule.encode(), (length + padding) // width


def wait_for_next():
    with open("/dev/tty", "r+b", buffering=0) as terminal:
        fd = terminal.fileno()
        width = os.get_terminal_size(fd).columns or 80
        rule, rows = border(width, label="Press any key to show the next command...", footer=True)
        settings = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd)
            terminal.write(rule)
            terminal.read(64)  # Consume multi-byte keys, such as arrows, in one step.
        finally:
            termios.tcsetattr(fd, termios.TCSAFLUSH, settings)
            terminal.write(b"\r\x1b[K")
            for _ in range(rows - 1):
                terminal.write(b"\x1b[A\r\x1b[K")


def main():
    parser = argparse.ArgumentParser(description="By default, compare live fixture output to saved snapshots.")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("-u", "--update", action="store_true", help="regenerate snapshots")
    modes.add_argument("-i", "--inspect", "-r", "--run", action="store_true", help="run fixture commands at the current terminal width")
    modes.add_argument("-l", "--list", action="store_true", help="list snapshot names")
    parser.add_argument("--step", action="store_true", help="with --inspect, wait for a key between commands")
    parser.add_argument("prefix", nargs="?", default="")
    args = parser.parse_intermixed_args()
    if args.step and not args.inspect:
        parser.error("--step requires --inspect")
    prefix = args.prefix.removesuffix(".snap").rstrip("/").replace("/", "-")
    selected = [c for c in cases if not prefix or c.name == prefix or c.name.startswith(prefix + "-")]
    if not selected:
        parser.error(f"unknown scenario: {args.prefix}")
    if args.list:
        for case in selected:
            print(case.name)
        return False
    if sys.platform != "darwin":
        parser.error("running the fixture CLI requires macOS; view saved output with cat")
    subprocess.run(["cargo", "build", "--locked", "-q", "-p", "seccy_cli", "--example", "snapshot-cli"],
                   cwd=HERE, check=True)
    metadata = subprocess.check_output(["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=HERE)
    binary = Path(json.loads(metadata)["target_directory"]) / "debug/examples/snapshot-cli"
    failed = False
    if not args.inspect and not prefix:
        expected = {HERE / (c.name + ".snap") for c in cases}
        for stale in sorted(set(HERE.rglob("*.snap")) - expected):
            print(f"orphaned snapshot: {stale.relative_to(HERE)}", file=sys.stderr)
            failed = True
    for i, case in enumerate(selected):
        try:
            width = (shutil.get_terminal_size().columns or 80) if args.inspect else case.width
            if args.inspect:
                out = sys.stdout.buffer
                heading, _ = border(width, label=f"seccy {shlex.join(case.args)}", scenario=case.name)
                out.write((b"\n" if i else b"") + heading + b"\n")
                out.flush()
            with fixture(binary, case) as (exe, opts, home):
                text = normalize(capture(exe, opts, case, width), home)
            # Keep SGR (colors and attributes) byte-for-byte, but don't replay
            # cursor movement, erase commands, or other controls when catting.
            unstyled = re.sub(r"\x1b\[[0-9;:]*m", "", text)
            if re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", unstyled):
                raise RuntimeError("unexpected terminal controls in snapshot")
            if args.inspect:
                out.write(text.encode())
                if text and not text.endswith("\n"):
                    out.write(b"\n")
                if args.step and i + 1 < len(selected):
                    out.flush()
                    try:
                        wait_for_next()
                    except OSError as err:
                        parser.exit(1, f"--step requires an interactive terminal: {err.strerror}\n")
                    except KeyboardInterrupt:
                        return 130
                footer, _ = border(width, footer=True)
                out.write(footer + b"\n")
                out.flush()
                continue
            path = HERE / (case.name + ".snap")
            if args.update:
                path.write_bytes(text.encode())
            elif not path.exists() or path.read_bytes() != text.encode():
                if not path.exists():
                    print(f"missing snapshot: {path.relative_to(HERE)}", file=sys.stderr)
                old = path.read_bytes().decode() if path.exists() else ""
                for line in difflib.unified_diff(old.splitlines(True), text.splitlines(True),
                                                 path.name, case.name + ".actual"):
                    sys.stdout.write(line.replace("\x1b", r"\x1b"))
                    if not line.endswith("\n"):
                        print("\n\\ No newline at end of file")
                failed = True
        except (OSError, RuntimeError, subprocess.SubprocessError) as err:
            print(f"{case.name}: {err}", file=sys.stderr)
            failed = True
    if not args.inspect:
        print(f"{len(selected)} snapshots {'need attention' if failed else 'updated' if args.update else 'match'}",
              file=sys.stderr)
    return failed


if __name__ == "__main__":
    sys.exit(main())
